/*
 * auth.h - Authentication, password hashing and role management.
 *
 * This module owns the in-memory user store and the credential file.
 * Passwords are never stored directly: only a random salt and a
 * PBKDF2-HMAC-SHA256 hash are written to disk.
 */
#ifndef AUTH_H
#define AUTH_H

#include <stddef.h>
#include <time.h>

/* Fixed limits keep this beginner-friendly project free of dynamic memory.
 * They are deliberately small but large enough for a demo controller. */
#define AUTH_USERNAME_MAX 32
#define AUTH_PASSWORD_MIN 8
#define AUTH_PASSWORD_MAX 128
#define AUTH_MAX_USERS 32
#define AUTH_SALT_LEN 16
#define AUTH_HASH_LEN 32
#define AUTH_CRED_PATH_MAX 512

/* PBKDF2 work factor. Higher is better but slower. Tune this for a real
 * deployment; 100,000 iterations keeps the demo and tests responsive. */
#define AUTH_PBKDF2_ITERATIONS 100000

/* Login throttling: after this many consecutive failures the account is
 * locked for AUTH_LOCKOUT_SECONDS. Throttle state is persisted next to the
 * credential file (path + ".state") so restarting the program does not
 * reset an attacker's failed-attempt budget. */
#define AUTH_MAX_FAILED_ATTEMPTS 3
#define AUTH_LOCKOUT_SECONDS 30

typedef enum {
    ROLE_NONE = 0,
    ROLE_OPERATOR = 1,
    ROLE_ADMIN = 2
} auth_role_t;

typedef enum {
    AUTH_OK = 0,
    AUTH_ERR_INVALID,    /* bad username, password or role */
    AUTH_ERR_DUPLICATE,  /* username already exists */
    AUTH_ERR_FULL,       /* user table is full */
    AUTH_ERR_IO,         /* credential file could not be read/written */
    AUTH_ERR_CRYPTO      /* password hashing failed */
} auth_result_t;

typedef enum {
    LOGIN_OK = 0,
    LOGIN_DENIED,   /* wrong username or password */
    LOGIN_LOCKED,   /* account temporarily locked after failures */
    LOGIN_ERROR     /* bad arguments or internal failure */
} login_result_t;

typedef struct {
    char username[AUTH_USERNAME_MAX + 1];
    auth_role_t role;
    unsigned char salt[AUTH_SALT_LEN];
    unsigned char hash[AUTH_HASH_LEN];
    unsigned int iterations;

    /* Rate-limiting state. Persisted in a separate state file, never in
     * the credential file. */
    unsigned int failed_attempts;
    time_t locked_until;
} auth_user_t;

typedef struct {
    char path[AUTH_CRED_PATH_MAX];
    char state_path[AUTH_CRED_PATH_MAX];
    auth_user_t users[AUTH_MAX_USERS];
    size_t user_count;

    /* Used to spend the same hashing work on unknown usernames, so an
     * attacker cannot easily tell whether an account exists by timing. */
    unsigned char dummy_salt[AUTH_SALT_LEN];
    unsigned char dummy_hash[AUTH_HASH_LEN];

    /* Throttle state for names that do not match any account. This keeps
     * username probing from getting a fresh budget after a restart. */
    unsigned int unknown_failed_attempts;
    time_t unknown_locked_until;
} auth_store_t;

/*
 * Load the user database from path and lockout state from path + ".state".
 * If the files do not exist, the store starts empty and AUTH_OK is returned
 * (the caller can create an admin). Returns AUTH_ERR_IO for other file errors
 * or malformed contents.
 */
auth_result_t auth_store_init(auth_store_t *store, const char *path);

/* Clear credentials and lockout state from memory. Safe with NULL. */
void auth_store_free(auth_store_t *store);

/* 1 if at least one account exists, otherwise 0 (also 0 for NULL). */
int auth_store_has_users(const auth_store_t *store);

/*
 * Validate a username/password, hash the password and append the user.
 * Usernames are 1..AUTH_USERNAME_MAX characters from [A-Za-z0-9_] and are
 * converted to lowercase. The credential file is rewritten atomically with
 * mode 0600. role must be ROLE_OPERATOR or ROLE_ADMIN.
 */
auth_result_t auth_register(auth_store_t *store,
                            const char *username,
                            const char *password,
                            auth_role_t role);

/*
 * Attempt a login. now comes from the caller so tests can simulate time
 * without sleeping. On success, *out_role receives the user's role.
 * Passwords are compared in constant time.
 */
login_result_t auth_login(auth_store_t *store,
                          const char *username,
                          const char *password,
                          time_t now,
                          auth_role_t *out_role);

/* Human-readable role name, e.g. "administrator". Never NULL. */
const char *auth_role_name(auth_role_t role);

/*
 * Check password policy. Returns 1 if acceptable, 0 otherwise.
 * If reason is provided, a short explanation is written into it.
 */
int auth_password_acceptable(const char *password, char *reason, size_t reason_size);

#endif /* AUTH_H */
