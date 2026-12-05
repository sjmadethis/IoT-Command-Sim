/*
 * main.c - Interactive agtech controller demo.
 *
 * Responsibilities:
 *   - create the data/log directories and load credentials
 *   - bootstrap the first administrator on an empty store
 *   - read input with explicit length checks and NUL termination
 *   - authenticate, enforce command permissions, dispatch commands
 *
 * All terminal input goes through read_line()/read_secret(), so every
 * string handed to strlen()/commands_parse() is guaranteed to be NUL
 * terminated and bounded.
 */
#include "auth.h"
#include "commands.h"
#include "logger.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define DATA_DIRECTORY "data"
#define LOG_DIRECTORY "logs"
#define CREDENTIAL_PATH "data/credentials"
#define LOG_PATH "logs/controller.log"

typedef enum {
    READ_OK = 0,
    READ_EOF,
    READ_TOO_LONG,
    READ_ERROR
} read_result_t;

typedef enum {
    ADMIN_CREATED = 0,
    ADMIN_QUIT,
    ADMIN_FATAL
} admin_result_t;

typedef struct {
    auth_role_t role;
    char username[AUTH_USERNAME_MAX + 1];
} session_t;

/* ------------------------------------------------------------------------- */
/* Terminal input                                                            */
/* ------------------------------------------------------------------------- */

static void secure_wipe(void *data, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)data;

    while (len-- > 0) {
        *p++ = 0;
    }
}

/*
 * Read one line into buffer. fgets() always NUL terminates a non-NULL
 * return, so strlen() below is safe. If the line did not fit, the rest is
 * drained and the caller gets READ_TOO_LONG instead of a silent truncation.
 */
static read_result_t read_line(const char *prompt,
                               char *buffer,
                               size_t capacity)
{
    size_t len;

    if (buffer == NULL || capacity == 0) {
        return READ_ERROR;
    }

    if (prompt != NULL) {
        (void)fputs(prompt, stdout);
        (void)fflush(stdout);
    }

    if (fgets(buffer, (int)capacity, stdin) == NULL) {
        return feof(stdin) ? READ_EOF : READ_ERROR;
    }

    len = strlen(buffer);
    if (len > 0 && buffer[len - 1] == '\n') {
        buffer[--len] = '\0';
    } else {
        int c;
        int extra = 0;

        while ((c = getchar()) != '\n' && c != EOF) {
            extra = 1;
        }
        if (extra) {
            buffer[0] = '\0';
            return READ_TOO_LONG;
        }
    }

    if (len > 0 && buffer[len - 1] == '\r') {
        buffer[--len] = '\0';
    }

    return READ_OK;
}

static read_result_t read_secret(const char *prompt,
                                 char *buffer,
                                 size_t capacity)
{
    struct termios original;
    struct termios no_echo;
    int is_tty = isatty(STDIN_FILENO);
    int echo_disabled = 0;
    read_result_t result;

    if (is_tty && tcgetattr(STDIN_FILENO, &original) == 0) {
        no_echo = original;
        no_echo.c_lflag &= ~(tcflag_t)ECHO;
        if (tcsetattr(STDIN_FILENO, TCSANOW, &no_echo) == 0) {
            echo_disabled = 1;
        }
    }

    result = read_line(prompt, buffer, capacity);

    if (echo_disabled) {
        (void)tcsetattr(STDIN_FILENO, TCSANOW, &original);
    }
    if (is_tty) {
        (void)fputc('\n', stdout);
        (void)fflush(stdout);
    }

    return result;
}

static void trim_whitespace(char *text)
{
    char *start = text;
    size_t len;

    while (*start != '\0' && isspace((unsigned char)*start)) {
        start++;
    }
    if (start != text) {
        memmove(text, start, strlen(start) + 1);
    }

    len = strlen(text);
    while (len > 0 && isspace((unsigned char)text[len - 1])) {
        text[--len] = '\0';
    }
}

static void copy_lowercase(char *destination,
                           size_t destination_size,
                           const char *source)
{
    size_t i;

    if (destination_size == 0) {
        return;
    }

    for (i = 0; i + 1 < destination_size && source[i] != '\0'; i++) {
        destination[i] = (char)tolower((unsigned char)source[i]);
    }
    destination[i] = '\0';
}

/* ------------------------------------------------------------------------- */
/* Messages and files                                                        */
/* ------------------------------------------------------------------------- */

static const char *auth_result_message(auth_result_t result)
{
    switch (result) {
    case AUTH_OK:
        return "ok";
    case AUTH_ERR_INVALID:
        return "invalid username, password or role";
    case AUTH_ERR_DUPLICATE:
        return "that username already exists";
    case AUTH_ERR_FULL:
        return "the user table is full";
    case AUTH_ERR_IO:
        return "credential storage could not be read or written";
    case AUTH_ERR_CRYPTO:
        return "the password could not be hashed";
    default:
        return "unknown authentication error";
    }
}

static int ensure_directory(const char *path)
{
    struct stat info;

    if (mkdir(path, S_IRWXU) == 0) {
        return 1;
    }
    if (errno != EEXIST) {
        (void)fprintf(stderr, "error: cannot create %s: %s\n",
                      path, strerror(errno));
        return 0;
    }
    if (stat(path, &info) != 0 || !S_ISDIR(info.st_mode)) {
        (void)fprintf(stderr, "error: %s is not a directory\n", path);
        return 0;
    }
    if (chmod(path, S_IRWXU) != 0) {
        (void)fprintf(stderr, "error: cannot tighten permissions on %s: %s\n",
                      path, strerror(errno));
        return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------------- */
/* Account setup                                                             */
/* ------------------------------------------------------------------------- */

static admin_result_t create_initial_admin(auth_store_t *store)
{
    for (;;) {
        char username[AUTH_USERNAME_MAX + 1];
        char password[AUTH_PASSWORD_MAX + 2];
        char confirm[AUTH_PASSWORD_MAX + 2];
        char reason[128];
        char display[AUTH_USERNAME_MAX + 1];
        read_result_t read_result;
        auth_result_t auth_result;

        read_result = read_line("No accounts exist.\n"
                                "Create administrator username: ",
                                username, sizeof username);
        if (read_result == READ_EOF) {
            return ADMIN_QUIT;
        }
        if (read_result != READ_OK) {
            (void)puts("Username is invalid or too long. Try again.");
            continue;
        }
        trim_whitespace(username);

        read_result = read_secret("Password: ", password, sizeof password);
        if (read_result == READ_EOF) {
            secure_wipe(password, sizeof password);
            return ADMIN_QUIT;
        }
        if (read_result != READ_OK) {
            secure_wipe(password, sizeof password);
            (void)puts("Password is too long. Try again.");
            continue;
        }

        read_result = read_secret("Confirm password: ",
                                  confirm, sizeof confirm);
        if (read_result == READ_EOF) {
            secure_wipe(password, sizeof password);
            secure_wipe(confirm, sizeof confirm);
            return ADMIN_QUIT;
        }
        if (read_result != READ_OK) {
            secure_wipe(password, sizeof password);
            secure_wipe(confirm, sizeof confirm);
            (void)puts("Password is too long. Try again.");
            continue;
        }

        if (strcmp(password, confirm) != 0) {
            secure_wipe(password, sizeof password);
            secure_wipe(confirm, sizeof confirm);
            (void)puts("Passwords do not match. Try again.");
            continue;
        }
        secure_wipe(confirm, sizeof confirm);

        if (!auth_password_acceptable(password,
                                      reason, sizeof reason)) {
            (void)printf("Weak password: %s\n", reason);
            secure_wipe(password, sizeof password);
            continue;
        }

        auth_result = auth_register(store, username, password, ROLE_ADMIN);
        secure_wipe(password, sizeof password);

        if (auth_result == AUTH_OK) {
            copy_lowercase(display, sizeof display, username);
            (void)printf("Administrator '%s' created.\n", display);
            logger_info("Created initial administrator '%s'", display);
            return ADMIN_CREATED;
        }

        (void)printf("Could not create account: %s\n",
                     auth_result_message(auth_result));

        if (auth_result == AUTH_ERR_IO ||
            auth_result == AUTH_ERR_CRYPTO ||
            auth_result == AUTH_ERR_FULL) {
            return ADMIN_FATAL;
        }
    }
}

static void handle_user_add(auth_store_t *store)
{
    char username[AUTH_USERNAME_MAX + 1];
    char password[AUTH_PASSWORD_MAX + 2];
    char confirm[AUTH_PASSWORD_MAX + 2];
    char role_text[16];
    char reason[128];
    char display[AUTH_USERNAME_MAX + 1];
    auth_role_t role = ROLE_OPERATOR;
    read_result_t read_result;
    auth_result_t auth_result;

    read_result = read_line("New username: ", username, sizeof username);
    if (read_result == READ_EOF) {
        return;
    }
    if (read_result != READ_OK) {
        (void)puts("Username is invalid or too long.");
        return;
    }
    trim_whitespace(username);

    read_result = read_secret("New password: ", password, sizeof password);
    if (read_result == READ_EOF) {
        secure_wipe(password, sizeof password);
        return;
    }
    if (read_result != READ_OK) {
        secure_wipe(password, sizeof password);
        (void)puts("Password is too long.");
        return;
    }

    read_result = read_secret("Confirm password: ", confirm, sizeof confirm);
    if (read_result == READ_EOF) {
        secure_wipe(password, sizeof password);
        secure_wipe(confirm, sizeof confirm);
        return;
    }
    if (read_result != READ_OK) {
        secure_wipe(password, sizeof password);
        secure_wipe(confirm, sizeof confirm);
        (void)puts("Password is too long.");
        return;
    }

    if (strcmp(password, confirm) != 0) {
        secure_wipe(password, sizeof password);
        secure_wipe(confirm, sizeof confirm);
        (void)puts("Passwords do not match. Nothing was changed.");
        return;
    }
    secure_wipe(confirm, sizeof confirm);

    if (!auth_password_acceptable(password, reason, sizeof reason)) {
        (void)printf("Weak password: %s\n", reason);
        secure_wipe(password, sizeof password);
        return;
    }

    read_result = read_line("Role [operator/admin] (operator): ",
                            role_text, sizeof role_text);
    if (read_result == READ_EOF) {
        secure_wipe(password, sizeof password);
        return;
    }
    if (read_result != READ_OK) {
        secure_wipe(password, sizeof password);
        (void)puts("Role is invalid or too long. Nothing was changed.");
        return;
    }

    trim_whitespace(role_text);
    if (role_text[0] == '\0') {
        role = ROLE_OPERATOR;
    } else {
        char lowered[16];

        copy_lowercase(lowered, sizeof lowered, role_text);
        if (strcmp(lowered, "operator") == 0) {
            role = ROLE_OPERATOR;
        } else if (strcmp(lowered, "admin") == 0) {
            role = ROLE_ADMIN;
        } else {
            secure_wipe(password, sizeof password);
            (void)puts("Role must be 'operator' or 'admin'. Nothing was changed.");
            return;
        }
    }

    auth_result = auth_register(store, username, password, role);
    secure_wipe(password, sizeof password);

    if (auth_result == AUTH_OK) {
        copy_lowercase(display, sizeof display, username);
        (void)printf("Created %s account '%s'.\n",
                     auth_role_name(role), display);
        logger_info("Administrator created %s account '%s'",
                    auth_role_name(role), display);
    } else {
        (void)printf("Could not create account: %s\n",
                     auth_result_message(auth_result));
        logger_warn("Account creation for '%s' failed: %s",
                    username, auth_result_message(auth_result));
    }
}

/* ------------------------------------------------------------------------- */
/* Commands                                                                  */
/* ------------------------------------------------------------------------- */

static void print_help(auth_role_t role)
{
    size_t i;

    (void)puts("Available commands:");
    for (i = 0; i < commands_count(); i++) {
        const command_spec_t *spec = commands_get(i);

        if (spec != NULL && commands_role_allows(role, spec->id)) {
            (void)printf("  %-16s %s\n", spec->name, spec->description);
        }
    }
}

static int handle_command(const parsed_command_t *command,
                          auth_store_t *store,
                          session_t *session,
                          int *irrigation_on)
{
    switch (command->id) {
    case CMD_IRRIGATION_ON:
        if (*irrigation_on) {
            (void)puts("Irrigation is already on.");
        } else {
            *irrigation_on = 1;
            (void)puts("Irrigation turned on.");
        }
        logger_info("%s executed %s",
                    session->username,
                    commands_name(command->id));
        break;

    case CMD_IRRIGATION_OFF:
        if (!*irrigation_on) {
            (void)puts("Irrigation is already off.");
        } else {
            *irrigation_on = 0;
            (void)puts("Irrigation turned off.");
        }
        logger_info("%s executed %s",
                    session->username,
                    commands_name(command->id));
        break;

    case CMD_GET_STATUS:
        (void)printf("Irrigation is %s.\n", *irrigation_on ? "ON" : "OFF");
        logger_info("%s executed %s",
                    session->username,
                    commands_name(command->id));
        break;

    case CMD_USER_ADD:
        handle_user_add(store);
        break;

    case CMD_HELP:
        print_help(session->role);
        break;

    case CMD_LOGOUT:
        logger_info("%s logged out", session->username);
        secure_wipe(session, sizeof *session);
        session->role = ROLE_NONE;
        (void)puts("Logged out.");
        break;

    case CMD_EXIT:
        logger_info("%s exited the controller", session->username);
        return 0;

    case CMD_UNKNOWN:
    default:
        (void)puts("Unknown command.");
        break;
    }

    return 1;
}

/* ------------------------------------------------------------------------- */
/* Entry point                                                               */
/* ------------------------------------------------------------------------- */

int main(void)
{
    auth_store_t store;
    session_t session;
    auth_result_t auth_result;
    int irrigation_on = 0;
    int running = 1;

    memset(&store, 0, sizeof store);
    memset(&session, 0, sizeof session);
    session.role = ROLE_NONE;

    if (!ensure_directory(DATA_DIRECTORY) ||
        !ensure_directory(LOG_DIRECTORY)) {
        return 1;
    }

    if (!logger_init(LOG_PATH)) {
        (void)fprintf(stderr,
                      "warning: could not open %s; logging to stderr\n",
                      LOG_PATH);
    }
    logger_info("Controller starting");

    auth_result = auth_store_init(&store, CREDENTIAL_PATH);
    if (auth_result != AUTH_OK) {
        logger_error("Could not load credentials: %s",
                     auth_result_message(auth_result));
        (void)fprintf(stderr, "error: could not load credentials: %s\n",
                      auth_result_message(auth_result));
        auth_store_free(&store);
        logger_close();
        return 1;
    }

    if (!auth_store_has_users(&store)) {
        admin_result_t admin_result = create_initial_admin(&store);

        if (admin_result == ADMIN_QUIT) {
            logger_info("Controller stopped before bootstrapping an account");
            auth_store_free(&store);
            logger_close();
            return 0;
        }
        if (admin_result == ADMIN_FATAL) {
            logger_error("Controller stopped during account bootstrap");
            auth_store_free(&store);
            logger_close();
            return 1;
        }
    }

    while (running) {
        if (session.role == ROLE_NONE) {
            char username[AUTH_USERNAME_MAX + 1];
            char password[AUTH_PASSWORD_MAX + 2];
            auth_role_t role = ROLE_NONE;
            login_result_t login_result;
            read_result_t read_result;

            read_result = read_line("Username: ",
                                    username, sizeof username);
            if (read_result == READ_EOF) {
                break;
            }
            if (read_result != READ_OK) {
                (void)puts("Username is invalid or too long.");
                continue;
            }
            trim_whitespace(username);
            if (username[0] == '\0') {
                (void)puts("Username is required.");
                continue;
            }

            read_result = read_secret("Password: ",
                                      password, sizeof password);
            if (read_result == READ_EOF) {
                secure_wipe(password, sizeof password);
                break;
            }
            if (read_result != READ_OK) {
                secure_wipe(password, sizeof password);
                (void)puts("Password is too long.");
                continue;
            }

            login_result = auth_login(&store, username, password,
                                      time(NULL), &role);
            secure_wipe(password, sizeof password);

            switch (login_result) {
            case LOGIN_OK:
                session.role = role;
                copy_lowercase(session.username,
                               sizeof session.username, username);
                (void)printf("Logged in as %s (%s).\n",
                             session.username, auth_role_name(role));
                logger_info("Login succeeded for '%s' as %s",
                            session.username, auth_role_name(role));
                break;

            case LOGIN_DENIED:
                (void)puts("Login denied.");
                logger_warn("Login failed for '%s'", username);
                break;

            case LOGIN_LOCKED:
                (void)puts("Account temporarily locked. Try again later.");
                logger_warn("Login blocked by lockout for '%s'", username);
                break;

            case LOGIN_ERROR:
            default:
                (void)puts("Login failed because of an internal error.");
                logger_error("Login error for '%s'", username);
                break;
            }

            continue;
        }

        {
            char line[COMMAND_INPUT_MAX + 2];
            char prompt[AUTH_USERNAME_MAX + 16];
            parsed_command_t command;
            parse_result_t parse_result;
            read_result_t read_result;

            (void)snprintf(prompt, sizeof prompt, "%s@agtech> ",
                           session.username);
            read_result = read_line(prompt, line, sizeof line);
            if (read_result == READ_EOF) {
                break;
            }
            if (read_result == READ_TOO_LONG) {
                (void)puts("Command is too long.");
                logger_warn("%s entered an overlong command",
                            session.username);
                continue;
            }
            if (read_result != READ_OK) {
                (void)puts("Input error.");
                continue;
            }

            parse_result = commands_parse(line, &command);
            if (parse_result != PARSE_OK) {
                (void)printf("Error: %s\n",
                             commands_parse_error(parse_result));
                continue;
            }

            if (!commands_role_allows(session.role, command.id)) {
                (void)printf("Permission denied: %s is not available to %s.\n",
                             command.text, auth_role_name(session.role));
                logger_warn("%s was denied %s",
                            session.username, command.text);
                continue;
            }

            running = handle_command(&command, &store, &session,
                                     &irrigation_on);
        }
    }

    if (session.role != ROLE_NONE) {
        logger_info("Session ended for '%s'", session.username);
    }
    logger_info("Controller stopped");

    secure_wipe(&session, sizeof session);
    auth_store_free(&store);
    logger_close();
    return 0;
}
