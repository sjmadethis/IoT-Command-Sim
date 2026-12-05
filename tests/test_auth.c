#include "auth.h"
#include "test_util.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    char directory[512];
    char credential_path[600];
    char state_path[640];
    char bad_credential_path[640];
    char reason[128];
    auth_store_t store;
    auth_store_t invalid_store;
    auth_role_t role = ROLE_NONE;
    time_t now = 1000;

    CHECK(test_make_temp_dir(directory, sizeof directory));
    (void)snprintf(credential_path, sizeof credential_path,
                   "%s/credentials", directory);
    (void)snprintf(state_path, sizeof state_path,
                   "%s.state", credential_path);
    (void)snprintf(bad_credential_path, sizeof bad_credential_path,
                   "%s/bad-credentials", directory);

    CHECK(auth_store_init(NULL, credential_path) == AUTH_ERR_INVALID);
    CHECK(auth_store_init(&invalid_store, NULL) == AUTH_ERR_INVALID);

    CHECK(auth_store_init(&store, credential_path) == AUTH_OK);
    CHECK(!auth_store_has_users(&store));
    CHECK(!auth_store_has_users(NULL));

    CHECK(!auth_password_acceptable(NULL, reason, sizeof reason));
    CHECK(reason[0] != '\0');
    CHECK(!auth_password_acceptable("Short1A", reason, sizeof reason));
    CHECK(!auth_password_acceptable("alllowercase1", reason, sizeof reason));
    CHECK(!auth_password_acceptable("ALLUPPERCASE1", reason, sizeof reason));
    CHECK(!auth_password_acceptable("NoDigitsHere", reason, sizeof reason));
    CHECK(auth_password_acceptable("GoodPass1", reason, sizeof reason));

    CHECK(auth_register(&store, "Alice", "GoodPass1", ROLE_ADMIN) == AUTH_OK);
    CHECK(auth_store_has_users(&store));
    CHECK(store.user_count == 1);
    CHECK(strcmp(store.users[0].username, "alice") == 0);
    CHECK(store.users[0].role == ROLE_ADMIN);
    CHECK(strcmp(auth_role_name(ROLE_ADMIN), "administrator") == 0);
    CHECK(strcmp(auth_role_name(ROLE_OPERATOR), "operator") == 0);

    CHECK(auth_register(&store, "alice", "GoodPass1", ROLE_OPERATOR) ==
          AUTH_ERR_DUPLICATE);
    CHECK(auth_register(&store, "bad name", "GoodPass1", ROLE_OPERATOR) ==
          AUTH_ERR_INVALID);
    CHECK(auth_register(&store, "bob", "weak", ROLE_OPERATOR) ==
          AUTH_ERR_INVALID);
    CHECK(auth_register(&store, "bob", "GoodPass1", ROLE_NONE) ==
          AUTH_ERR_INVALID);

    CHECK(auth_register(&store, "bob", "GoodPass1", ROLE_OPERATOR) == AUTH_OK);
    CHECK(store.user_count == 2);
    CHECK(memcmp(store.users[0].salt, store.users[1].salt,
                 AUTH_SALT_LEN) != 0);
    CHECK(memcmp(store.users[0].hash, store.users[1].hash,
                 AUTH_HASH_LEN) != 0);
    CHECK(test_file_mode(credential_path) == 0600);

    CHECK(auth_login(&store, "alice", "GoodPass1", now, &role) == LOGIN_OK);
    CHECK(role == ROLE_ADMIN);
    CHECK(auth_login(&store, "ALICE", "GoodPass1", now, &role) == LOGIN_OK);
    CHECK(auth_login(&store, "alice", "WrongPass1", now, &role) ==
          LOGIN_DENIED);
    CHECK(role == ROLE_NONE);

    /* A successful login clears the failure counter. */
    CHECK(auth_login(&store, "alice", "GoodPass1", now, &role) == LOGIN_OK);

    /* Three failures lock the account even if the next password is right. */
    now = 2000;
    CHECK(auth_login(&store, "alice", "WrongPass1", now, &role) ==
          LOGIN_DENIED);
    CHECK(auth_login(&store, "alice", "WrongPass1", now, &role) ==
          LOGIN_DENIED);
    CHECK(auth_login(&store, "alice", "WrongPass1", now, &role) ==
          LOGIN_DENIED);
    CHECK(auth_login(&store, "alice", "GoodPass1", now, &role) ==
          LOGIN_LOCKED);
    CHECK(auth_login(&store, "alice", "GoodPass1",
                     now + AUTH_LOCKOUT_SECONDS - 1, &role) == LOGIN_LOCKED);
    CHECK(auth_login(&store, "alice", "GoodPass1",
                     now + AUTH_LOCKOUT_SECONDS + 1, &role) == LOGIN_OK);

    /* Failed attempts survive a restart. */
    CHECK(test_file_mode(state_path) == 0600);
    now = 3000;
    CHECK(auth_login(&store, "alice", "WrongPass1", now, &role) ==
          LOGIN_DENIED);
    CHECK(auth_login(&store, "alice", "WrongPass1", now, &role) ==
          LOGIN_DENIED);

    auth_store_free(&store);
    CHECK(auth_store_init(&store, credential_path) == AUTH_OK);
    CHECK(auth_login(&store, "alice", "WrongPass1", now, &role) ==
          LOGIN_DENIED);
    CHECK(auth_login(&store, "alice", "GoodPass1", now, &role) ==
          LOGIN_LOCKED);

    auth_store_free(&store);
    CHECK(auth_store_init(&store, credential_path) == AUTH_OK);
    CHECK(auth_login(&store, "alice", "GoodPass1", now, &role) ==
          LOGIN_LOCKED);
    CHECK(auth_login(&store, "alice", "GoodPass1",
                     now + AUTH_LOCKOUT_SECONDS + 1, &role) == LOGIN_OK);

    /* Unknown usernames also get a persistent throttle budget. */
    now = 5000;
    CHECK(auth_login(&store, "ghost", "WrongPass1", now, &role) ==
          LOGIN_DENIED);
    CHECK(auth_login(&store, "ghost", "WrongPass1", now, &role) ==
          LOGIN_DENIED);

    auth_store_free(&store);
    CHECK(auth_store_init(&store, credential_path) == AUTH_OK);
    CHECK(auth_login(&store, "ghost", "WrongPass1", now, &role) ==
          LOGIN_DENIED);

    auth_store_free(&store);
    CHECK(auth_store_init(&store, credential_path) == AUTH_OK);
    CHECK(auth_login(&store, "ghost", "Anything1", now, &role) ==
          LOGIN_LOCKED);
    auth_store_free(&store);

    /* Malformed credential and state files are rejected, not half-loaded. */
    {
        FILE *file = fopen(bad_credential_path, "w");

        CHECK(file != NULL);
        if (file != NULL) {
            (void)fputs("this is not a credential line\n", file);
            (void)fclose(file);
        }
        CHECK(auth_store_init(&store, bad_credential_path) == AUTH_ERR_IO);
        CHECK(store.user_count == 0);
        (void)unlink(bad_credential_path);
    }

    {
        FILE *file = fopen(state_path, "w");

        CHECK(file != NULL);
        if (file != NULL) {
            (void)fputs("alice nope nope\n", file);
            (void)fclose(file);
        }
        CHECK(auth_store_init(&store, credential_path) == AUTH_ERR_IO);
        (void)unlink(state_path);
    }

    (void)unlink(credential_path);
    (void)unlink(state_path);
    (void)rmdir(directory);
    return test_finish("test_auth");
}
