/*
 * auth.c - Credential storage, PBKDF2 password hashing and login throttling.
 *
 * Security properties:
 *   - Salts come from the operating system CSPRNG, never from rand()/time().
 *   - Passwords are derived with PBKDF2-HMAC-SHA256 and compared in
 *     constant time.
 *   - Credentials and lockout state are written atomically with mode 0600.
 *   - Failed-attempt counters are persisted, so restarting the process does
 *     not reset the lockout.
 *   - Unknown usernames still pay the same hashing cost as real ones.
 */
#include "auth.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <CommonCrypto/CommonKeyDerivation.h>
#include <CommonCrypto/CommonRandom.h>
#else
#include <openssl/evp.h>
#include <openssl/rand.h>
#endif

#define AUTH_TMP_PATH_MAX (AUTH_CRED_PATH_MAX + 32)
#define AUTH_LINE_MAX 1024
#define AUTH_MAX_ITERATIONS 10000000u
#define AUTH_MAX_STORED_FAILURES 1000000u
#define AUTH_UNKNOWN_NAME "*unknown*"

/* ------------------------------------------------------------------------- */
/* Small helpers                                                             */
/* ------------------------------------------------------------------------- */

static void secure_zero(void *data, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)data;

    while (len-- > 0) {
        *p++ = 0;
    }
}

static int random_fill(void *buffer, size_t len)
{
#if defined(__APPLE__)
    return CCRandomGenerateBytes(buffer, len) == kCCSuccess ? 0 : -1;
#else
    if (len > (size_t)INT_MAX) {
        return -1;
    }
    return RAND_bytes((unsigned char *)buffer, (int)len) == 1 ? 0 : -1;
#endif
}

static int derive_key(const char *password,
                      size_t password_len,
                      const unsigned char *salt,
                      size_t salt_len,
                      unsigned int iterations,
                      unsigned char out[AUTH_HASH_LEN])
{
#if defined(__APPLE__)
    return CCKeyDerivationPBKDF(kCCPBKDF2,
                                password,
                                password_len,
                                salt,
                                salt_len,
                                kCCPRFHmacAlgSHA256,
                                iterations,
                                out,
                                AUTH_HASH_LEN) == kCCSuccess ? 0 : -1;
#else
    if (password_len > (size_t)INT_MAX ||
        salt_len > (size_t)INT_MAX ||
        iterations > (unsigned int)INT_MAX) {
        return -1;
    }

    return PKCS5_PBKDF2_HMAC(password,
                             (int)password_len,
                             salt,
                             (int)salt_len,
                             (int)iterations,
                             EVP_sha256(),
                             AUTH_HASH_LEN,
                             out) == 1 ? 0 : -1;
#endif
}

static int constant_time_equal(const unsigned char *a,
                               const unsigned char *b,
                               size_t len)
{
    unsigned char diff = 0;
    size_t i;

    for (i = 0; i < len; i++) {
        diff |= (unsigned char)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static void encode_hex(const unsigned char *bytes, size_t len, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < len; i++) {
        out[i * 2] = digits[bytes[i] >> 4];
        out[i * 2 + 1] = digits[bytes[i] & 0x0f];
    }
    out[len * 2] = '\0';
}

static int decode_hex(const char *text, unsigned char *out, size_t len)
{
    size_t i;

    if (strlen(text) != len * 2) {
        return -1;
    }

    for (i = 0; i < len; i++) {
        int hi = hex_value(text[i * 2]);
        int lo = hex_value(text[i * 2 + 1]);

        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return 0;
}

static void trim_eol(char *text)
{
    size_t len = strlen(text);

    while (len > 0 &&
           (text[len - 1] == '\n' || text[len - 1] == '\r')) {
        text[--len] = '\0';
    }
}

static int normalize_username(const char *input,
                              char out[AUTH_USERNAME_MAX + 1])
{
    size_t len;
    size_t i;

    if (input == NULL) {
        return -1;
    }

    len = strlen(input);
    if (len == 0 || len > AUTH_USERNAME_MAX) {
        return -1;
    }

    for (i = 0; i < len; i++) {
        char c = (char)tolower((unsigned char)input[i]);

        if (!((c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') ||
              c == '_')) {
            return -1;
        }
        out[i] = c;
    }
    out[len] = '\0';
    return 0;
}

static void set_reason(char *reason, size_t reason_size, const char *message)
{
    if (reason != NULL && reason_size > 0) {
        (void)snprintf(reason, reason_size, "%s", message);
    }
}

static const char *role_to_token(auth_role_t role)
{
    switch (role) {
    case ROLE_ADMIN:
        return "admin";
    case ROLE_OPERATOR:
        return "operator";
    default:
        return NULL;
    }
}

static int parse_role_token(const char *token, auth_role_t *out)
{
    if (strcmp(token, "admin") == 0) {
        *out = ROLE_ADMIN;
        return 0;
    }
    if (strcmp(token, "operator") == 0) {
        *out = ROLE_OPERATOR;
        return 0;
    }
    return -1;
}

static auth_user_t *find_user(auth_store_t *store, const char *username)
{
    size_t i;

    for (i = 0; i < store->user_count; i++) {
        if (strcmp(store->users[i].username, username) == 0) {
            return &store->users[i];
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------------- */
/* Atomic file writing                                                       */
/* ------------------------------------------------------------------------- */

static int temp_open(const char *path,
                     char *tmp_path,
                     size_t tmp_size,
                     FILE **out)
{
    int written;
    int fd;
    FILE *file;

    written = snprintf(tmp_path, tmp_size, "%s.tmp.XXXXXX", path);
    if (written < 0 || (size_t)written >= tmp_size) {
        return -1;
    }

    fd = mkstemp(tmp_path);
    if (fd < 0) {
        return -1;
    }

    if (fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        (void)close(fd);
        (void)unlink(tmp_path);
        return -1;
    }

    file = fdopen(fd, "w");
    if (file == NULL) {
        (void)close(fd);
        (void)unlink(tmp_path);
        return -1;
    }

    *out = file;
    return 0;
}

static int temp_commit(FILE *file, const char *tmp_path, const char *path)
{
    int ok = 1;

    if (fflush(file) != 0) {
        ok = 0;
    }
    if (ok && fsync(fileno(file)) != 0) {
        ok = 0;
    }
    if (fclose(file) != 0) {
        ok = 0;
    }

    if (!ok) {
        (void)unlink(tmp_path);
        return -1;
    }

    if (rename(tmp_path, path) != 0) {
        (void)unlink(tmp_path);
        return -1;
    }
    return 0;
}

static void sync_parent_directory(const char *path)
{
    char directory[AUTH_CRED_PATH_MAX];
    char *slash;
    int fd;

    if (snprintf(directory, sizeof directory, "%s", path) < 0) {
        return;
    }

    slash = strrchr(directory, '/');
    if (slash == NULL) {
        (void)snprintf(directory, sizeof directory, ".");
    } else if (slash == directory) {
        slash[1] = '\0';
    } else {
        *slash = '\0';
    }

    fd = open(directory, O_RDONLY);
    if (fd >= 0) {
        (void)fsync(fd);
        (void)close(fd);
    }
}

/* ------------------------------------------------------------------------- */
/* Credential file                                                           */
/* ------------------------------------------------------------------------- */

static int split_fields(char *line, char *fields[], int max_fields)
{
    int count = 0;
    char *cursor = line;

    for (;;) {
        char *colon;

        if (count == max_fields) {
            return -1;
        }
        fields[count++] = cursor;

        colon = strchr(cursor, ':');
        if (colon == NULL) {
            break;
        }
        *colon = '\0';
        cursor = colon + 1;
    }
    return count;
}

static int parse_credential_line(char *line, auth_user_t *user)
{
    char *fields[5];
    char normalized[AUTH_USERNAME_MAX + 1];
    auth_role_t role;
    char *end = NULL;
    unsigned long iterations;
    unsigned char salt[AUTH_SALT_LEN];
    unsigned char hash[AUTH_HASH_LEN];

    if (split_fields(line, fields, 5) != 5) {
        return -1;
    }

    if (normalize_username(fields[0], normalized) != 0 ||
        parse_role_token(fields[1], &role) != 0) {
        return -1;
    }

    errno = 0;
    iterations = strtoul(fields[2], &end, 10);
    if (errno != 0 || end == fields[2] || *end != '\0' ||
        iterations == 0 || iterations > AUTH_MAX_ITERATIONS) {
        return -1;
    }

    if (decode_hex(fields[3], salt, sizeof salt) != 0 ||
        decode_hex(fields[4], hash, sizeof hash) != 0) {
        return -1;
    }

    memset(user, 0, sizeof *user);
    (void)snprintf(user->username, sizeof user->username, "%s", normalized);
    user->role = role;
    memcpy(user->salt, salt, sizeof salt);
    memcpy(user->hash, hash, sizeof hash);
    user->iterations = (unsigned int)iterations;
    return 0;
}

static auth_result_t credentials_load(auth_store_t *store)
{
    FILE *file;
    char line[AUTH_LINE_MAX];
    auth_result_t result = AUTH_OK;

    file = fopen(store->path, "r");
    if (file == NULL) {
        return errno == ENOENT ? AUTH_OK : AUTH_ERR_IO;
    }

    while (fgets(line, sizeof line, file) != NULL) {
        int has_newline = strchr(line, '\n') != NULL;
        auth_user_t user;

        if (!has_newline && !feof(file)) {
            result = AUTH_ERR_IO;
            break;
        }

        trim_eol(line);
        if (line[0] == '\0' || line[0] == '#') {
            continue;
        }

        if (parse_credential_line(line, &user) != 0 ||
            store->user_count >= AUTH_MAX_USERS ||
            find_user(store, user.username) != NULL) {
            result = AUTH_ERR_IO;
            break;
        }

        store->users[store->user_count++] = user;
    }

    if (ferror(file)) {
        result = AUTH_ERR_IO;
    }

    (void)fclose(file);
    return result;
}

static int credentials_save(const auth_store_t *store)
{
    char tmp_path[AUTH_TMP_PATH_MAX];
    FILE *file;
    size_t i;
    int failed = 0;

    if (temp_open(store->path, tmp_path, sizeof tmp_path, &file) != 0) {
        return -1;
    }

    if (fprintf(file, "# agtech credentials v1\n") < 0) {
        failed = 1;
    }

    for (i = 0; !failed && i < store->user_count; i++) {
        char salt_hex[AUTH_SALT_LEN * 2 + 1];
        char hash_hex[AUTH_HASH_LEN * 2 + 1];
        const auth_user_t *user = &store->users[i];

        encode_hex(user->salt, AUTH_SALT_LEN, salt_hex);
        encode_hex(user->hash, AUTH_HASH_LEN, hash_hex);

        if (fprintf(file, "%s:%s:%u:%s:%s\n",
                    user->username,
                    role_to_token(user->role),
                    user->iterations,
                    salt_hex,
                    hash_hex) < 0) {
            failed = 1;
        }
    }

    if (failed) {
        (void)fclose(file);
        (void)unlink(tmp_path);
        return -1;
    }

    if (temp_commit(file, tmp_path, store->path) != 0) {
        return -1;
    }

    sync_parent_directory(store->path);
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Lockout state file                                                        */
/* ------------------------------------------------------------------------- */

static auth_result_t state_load(auth_store_t *store)
{
    FILE *file;
    char line[AUTH_LINE_MAX];
    auth_result_t result = AUTH_OK;

    file = fopen(store->state_path, "r");
    if (file == NULL) {
        return errno == ENOENT ? AUTH_OK : AUTH_ERR_IO;
    }

    while (fgets(line, sizeof line, file) != NULL) {
        int has_newline = strchr(line, '\n') != NULL;
        char name[64];
        unsigned int failed;
        long long locked;
        int consumed = 0;
        int fields;

        if (!has_newline && !feof(file)) {
            result = AUTH_ERR_IO;
            break;
        }

        trim_eol(line);
        if (line[0] == '\0' || line[0] == '#') {
            continue;
        }

        fields = sscanf(line, "%63s %u %lld %n",
                        name, &failed, &locked, &consumed);
        if (fields != 3 || consumed <= 0 ||
            failed > AUTH_MAX_STORED_FAILURES || locked < 0) {
            result = AUTH_ERR_IO;
            break;
        }

        while (isspace((unsigned char)line[consumed])) {
            consumed++;
        }
        if (line[consumed] != '\0') {
            result = AUTH_ERR_IO;
            break;
        }

        if (strcmp(name, AUTH_UNKNOWN_NAME) == 0) {
            store->unknown_failed_attempts = failed;
            store->unknown_locked_until = (time_t)locked;
        } else {
            char normalized[AUTH_USERNAME_MAX + 1];
            auth_user_t *user;

            if (normalize_username(name, normalized) != 0) {
                result = AUTH_ERR_IO;
                break;
            }

            user = find_user(store, normalized);
            if (user != NULL) {
                user->failed_attempts = failed;
                user->locked_until = (time_t)locked;
            }
            /* Entries for deleted users are ignored. */
        }
    }

    if (ferror(file)) {
        result = AUTH_ERR_IO;
    }

    (void)fclose(file);
    return result;
}

static int state_save(const auth_store_t *store)
{
    char tmp_path[AUTH_TMP_PATH_MAX];
    FILE *file;
    size_t i;
    int failed = 0;

    if (temp_open(store->state_path, tmp_path, sizeof tmp_path, &file) != 0) {
        return -1;
    }

    if (fprintf(file, "# agtech lockout state v1\n") < 0) {
        failed = 1;
    }

    if (!failed &&
        (store->unknown_failed_attempts > 0 ||
         store->unknown_locked_until > 0)) {
        if (fprintf(file, "%s %u %lld\n",
                    AUTH_UNKNOWN_NAME,
                    store->unknown_failed_attempts,
                    (long long)store->unknown_locked_until) < 0) {
            failed = 1;
        }
    }

    for (i = 0; !failed && i < store->user_count; i++) {
        const auth_user_t *user = &store->users[i];

        if (user->failed_attempts == 0 && user->locked_until == 0) {
            continue;
        }

        if (fprintf(file, "%s %u %lld\n",
                    user->username,
                    user->failed_attempts,
                    (long long)user->locked_until) < 0) {
            failed = 1;
        }
    }

    if (failed) {
        (void)fclose(file);
        (void)unlink(tmp_path);
        return -1;
    }

    if (temp_commit(file, tmp_path, store->state_path) != 0) {
        return -1;
    }

    sync_parent_directory(store->state_path);
    return 0;
}

static void record_failure(unsigned int *failed_attempts,
                           time_t *locked_until,
                           time_t now)
{
    if (*locked_until > 0 && now >= *locked_until) {
        *failed_attempts = 0;
        *locked_until = 0;
    }

    if (*failed_attempts < UINT_MAX) {
        (*failed_attempts)++;
    }

    if (*failed_attempts >= AUTH_MAX_FAILED_ATTEMPTS) {
        *locked_until = now + (time_t)AUTH_LOCKOUT_SECONDS;
    }
}

/* ------------------------------------------------------------------------- */
/* Public API                                                                */
/* ------------------------------------------------------------------------- */

auth_result_t auth_store_init(auth_store_t *store, const char *path)
{
    auth_result_t result;
    int written;

    if (store == NULL || path == NULL || path[0] == '\0') {
        return AUTH_ERR_INVALID;
    }

    memset(store, 0, sizeof *store);

    written = snprintf(store->path, sizeof store->path, "%s", path);
    if (written < 0 || (size_t)written >= sizeof store->path) {
        secure_zero(store, sizeof *store);
        return AUTH_ERR_INVALID;
    }

    written = snprintf(store->state_path, sizeof store->state_path,
                       "%s.state", path);
    if (written < 0 || (size_t)written >= sizeof store->state_path) {
        secure_zero(store, sizeof *store);
        return AUTH_ERR_INVALID;
    }

    if (random_fill(store->dummy_salt, sizeof store->dummy_salt) != 0 ||
        random_fill(store->dummy_hash, sizeof store->dummy_hash) != 0) {
        secure_zero(store, sizeof *store);
        return AUTH_ERR_CRYPTO;
    }

    result = credentials_load(store);
    if (result != AUTH_OK) {
        secure_zero(store, sizeof *store);
        return result;
    }

    result = state_load(store);
    if (result != AUTH_OK) {
        secure_zero(store, sizeof *store);
        return result;
    }

    return AUTH_OK;
}

void auth_store_free(auth_store_t *store)
{
    if (store != NULL) {
        secure_zero(store, sizeof *store);
    }
}

int auth_store_has_users(const auth_store_t *store)
{
    if (store == NULL) {
        return 0;
    }
    return store->user_count > 0;
}

auth_result_t auth_register(auth_store_t *store,
                            const char *username,
                            const char *password,
                            auth_role_t role)
{
    char normalized[AUTH_USERNAME_MAX + 1];
    auth_user_t user;
    size_t password_len;

    if (store == NULL || username == NULL || password == NULL) {
        return AUTH_ERR_INVALID;
    }

    if (normalize_username(username, normalized) != 0) {
        return AUTH_ERR_INVALID;
    }
    if (role != ROLE_OPERATOR && role != ROLE_ADMIN) {
        return AUTH_ERR_INVALID;
    }
    if (!auth_password_acceptable(password, NULL, 0)) {
        return AUTH_ERR_INVALID;
    }
    if (store->user_count >= AUTH_MAX_USERS) {
        return AUTH_ERR_FULL;
    }
    if (find_user(store, normalized) != NULL) {
        return AUTH_ERR_DUPLICATE;
    }

    memset(&user, 0, sizeof user);
    (void)snprintf(user.username, sizeof user.username, "%s", normalized);
    user.role = role;
    user.iterations = AUTH_PBKDF2_ITERATIONS;

    if (random_fill(user.salt, sizeof user.salt) != 0) {
        secure_zero(&user, sizeof user);
        return AUTH_ERR_CRYPTO;
    }

    password_len = strlen(password);
    if (derive_key(password, password_len,
                   user.salt, sizeof user.salt,
                   user.iterations, user.hash) != 0) {
        secure_zero(&user, sizeof user);
        return AUTH_ERR_CRYPTO;
    }

    store->users[store->user_count] = user;
    store->user_count++;

    if (credentials_save(store) != 0) {
        store->user_count--;
        secure_zero(&store->users[store->user_count],
                    sizeof store->users[store->user_count]);
        secure_zero(&user, sizeof user);
        return AUTH_ERR_IO;
    }

    secure_zero(&user, sizeof user);
    return AUTH_OK;
}

login_result_t auth_login(auth_store_t *store,
                          const char *username,
                          const char *password,
                          time_t now,
                          auth_role_t *out_role)
{
    char normalized[AUTH_USERNAME_MAX + 1];
    auth_user_t *user = NULL;
    unsigned char computed[AUTH_HASH_LEN];
    size_t password_len;
    size_t derive_len;
    int overlong;
    int matches;

    if (out_role != NULL) {
        *out_role = ROLE_NONE;
    }

    if (store == NULL || username == NULL || password == NULL) {
        return LOGIN_ERROR;
    }

    if (normalize_username(username, normalized) == 0) {
        user = find_user(store, normalized);
    }

    password_len = strlen(password);
    overlong = password_len > AUTH_PASSWORD_MAX;
    derive_len = overlong ? AUTH_PASSWORD_MAX : password_len;

    if (user != NULL) {
        if (user->locked_until > 0 && now < user->locked_until) {
            return LOGIN_LOCKED;
        }
        if (user->locked_until > 0 && now >= user->locked_until) {
            user->failed_attempts = 0;
            user->locked_until = 0;
        }

        if (derive_key(password, derive_len,
                       user->salt, sizeof user->salt,
                       user->iterations, computed) != 0) {
            return LOGIN_ERROR;
        }

        matches = !overlong &&
                  constant_time_equal(computed, user->hash, AUTH_HASH_LEN);
        secure_zero(computed, sizeof computed);

        if (matches) {
            user->failed_attempts = 0;
            user->locked_until = 0;
            if (state_save(store) != 0) {
                return LOGIN_ERROR;
            }
            if (out_role != NULL) {
                *out_role = user->role;
            }
            return LOGIN_OK;
        }

        record_failure(&user->failed_attempts, &user->locked_until, now);
        if (state_save(store) != 0) {
            return LOGIN_ERROR;
        }
        return LOGIN_DENIED;
    }

    if (store->unknown_locked_until > 0 &&
        now < store->unknown_locked_until) {
        return LOGIN_LOCKED;
    }
    if (store->unknown_locked_until > 0 &&
        now >= store->unknown_locked_until) {
        store->unknown_failed_attempts = 0;
        store->unknown_locked_until = 0;
    }

    if (derive_key(password, derive_len,
                   store->dummy_salt, sizeof store->dummy_salt,
                   AUTH_PBKDF2_ITERATIONS, computed) != 0) {
        return LOGIN_ERROR;
    }

    /* Always a mismatch, but the work is spent to keep timing similar. */
    matches = constant_time_equal(computed, store->dummy_hash, AUTH_HASH_LEN);
    (void)matches;
    secure_zero(computed, sizeof computed);

    record_failure(&store->unknown_failed_attempts,
                   &store->unknown_locked_until, now);
    if (state_save(store) != 0) {
        return LOGIN_ERROR;
    }
    return LOGIN_DENIED;
}

const char *auth_role_name(auth_role_t role)
{
    switch (role) {
    case ROLE_ADMIN:
        return "administrator";
    case ROLE_OPERATOR:
        return "operator";
    case ROLE_NONE:
        return "none";
    default:
        return "unknown";
    }
}

int auth_password_acceptable(const char *password,
                             char *reason,
                             size_t reason_size)
{
    size_t len;
    size_t i;
    int has_upper = 0;
    int has_lower = 0;
    int has_digit = 0;

    set_reason(reason, reason_size, "");

    if (password == NULL) {
        set_reason(reason, reason_size, "password is required");
        return 0;
    }

    len = strlen(password);
    if (len < AUTH_PASSWORD_MIN) {
        set_reason(reason, reason_size,
                   "password must be at least 8 characters");
        return 0;
    }
    if (len > AUTH_PASSWORD_MAX) {
        set_reason(reason, reason_size,
                   "password must be at most 128 characters");
        return 0;
    }

    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)password[i];

        if (c >= 'A' && c <= 'Z') {
            has_upper = 1;
        } else if (c >= 'a' && c <= 'z') {
            has_lower = 1;
        } else if (c >= '0' && c <= '9') {
            has_digit = 1;
        }
    }

    if (!has_upper || !has_lower || !has_digit) {
        set_reason(reason, reason_size,
                   "password needs uppercase, lowercase and a digit");
        return 0;
    }

    return 1;
}
