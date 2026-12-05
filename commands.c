/*
 * commands.c - Command parsing, whitelist and role-based permissions.
 *
 * Design choices for safety:
 *   - Parsing is a strict whitelist. Nothing is executed through a shell.
 *   - Input is trimmed, length-checked and character-checked before lookup.
 *   - NULL pointers and empty input produce explicit error results.
 *   - Role checks are centralised here so main.c cannot accidentally skip one.
 */
#include "commands.h"

#include <ctype.h>
#include <string.h>

/*
 * The only commands the controller understands.
 *
 * required_role uses the numeric order from auth.h:
 *   ROLE_OPERATOR (1) < ROLE_ADMIN (2)
 * so "role >= required_role" means an admin may run operator commands too.
 *
 * USER_ADD is the administrative action used to demonstrate role separation.
 */
static const command_spec_t k_commands[] = {
    { CMD_IRRIGATION_ON,  "IRRIGATION_ON",  ROLE_OPERATOR,
      "Turn simulated irrigation on" },
    { CMD_IRRIGATION_OFF, "IRRIGATION_OFF", ROLE_OPERATOR,
      "Turn simulated irrigation off" },
    { CMD_GET_STATUS,     "GET_STATUS",     ROLE_OPERATOR,
      "Show whether irrigation is on or off" },
    { CMD_USER_ADD,       "USER_ADD",       ROLE_ADMIN,
      "Create a new operator account (administrator only)" },
    { CMD_HELP,           "HELP",           ROLE_OPERATOR,
      "List available commands" },
    { CMD_LOGOUT,         "LOGOUT",         ROLE_OPERATOR,
      "End the current session" },
    { CMD_EXIT,           "EXIT",           ROLE_OPERATOR,
      "Quit the program" }
};

size_t commands_count(void)
{
    return sizeof(k_commands) / sizeof(k_commands[0]);
}

const command_spec_t *commands_get(size_t index)
{
    if (index >= commands_count()) {
        return NULL;
    }
    return &k_commands[index];
}

const char *commands_name(command_id_t id)
{
    size_t i;

    for (i = 0; i < commands_count(); i++) {
        if (k_commands[i].id == id) {
            return k_commands[i].name;
        }
    }
    return "UNKNOWN";
}

int commands_role_allows(auth_role_t role, command_id_t id)
{
    size_t i;

    /* Unauthenticated callers have ROLE_NONE and may run nothing. */
    if (role != ROLE_OPERATOR && role != ROLE_ADMIN) {
        return 0;
    }

    for (i = 0; i < commands_count(); i++) {
        if (k_commands[i].id == id) {
            return role >= k_commands[i].required_role;
        }
    }

    /* Unknown command IDs are never allowed. */
    return 0;
}

/*
 * Copy up to len characters from start into out->text.
 * The caller guarantees len <= COMMAND_MAX_LEN.
 */
static void copy_trimmed_text(parsed_command_t *out, const char *start, size_t len)
{
    memcpy(out->text, start, len);
    out->text[len] = '\0';
}

parse_result_t commands_parse(const char *input, parsed_command_t *out)
{
    const char *start;
    const char *end;
    size_t input_len;
    size_t len;
    size_t i;

    /* Always clear the output first, even when the input is invalid. */
    if (out == NULL) {
        return PARSE_ERROR_NULL;
    }
    memset(out, 0, sizeof(*out));
    out->id = CMD_UNKNOWN;

    if (input == NULL) {
        return PARSE_ERROR_NULL;
    }

    input_len = strlen(input);
    if (input_len > COMMAND_INPUT_MAX) {
        return PARSE_ERROR_TOO_LONG;
    }

    /* Trim leading and trailing whitespace (spaces, tabs, CR, LF). */
    start = input;
    while (*start != '\0' && isspace((unsigned char)*start)) {
        start++;
    }

    end = input + input_len;
    while (end > start && isspace((unsigned char)end[-1])) {
        end--;
    }

    len = (size_t)(end - start);
    if (len == 0) {
        return PARSE_ERROR_EMPTY;
    }
    if (len > COMMAND_MAX_LEN) {
        return PARSE_ERROR_TOO_LONG;
    }

    /*
     * Commands contain only uppercase letters, digits and underscores.
     * Rejecting other characters (including embedded spaces and shell
     * metacharacters) keeps the command surface deliberately tiny.
     */
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)start[i];

        if (!((c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') ||
              c == '_')) {
            copy_trimmed_text(out, start, len);
            return PARSE_ERROR_INVALID_CHARS;
        }
    }

    copy_trimmed_text(out, start, len);

    /* Exact, case-sensitive match against the whitelist. */
    for (i = 0; i < commands_count(); i++) {
        if (strcmp(out->text, k_commands[i].name) == 0) {
            out->id = k_commands[i].id;
            return PARSE_OK;
        }
    }

    return PARSE_ERROR_UNKNOWN;
}

const char *commands_parse_error(parse_result_t result)
{
    switch (result) {
    case PARSE_OK:
        return "ok";
    case PARSE_ERROR_NULL:
        return "missing input";
    case PARSE_ERROR_EMPTY:
        return "empty command";
    case PARSE_ERROR_TOO_LONG:
        return "command is too long";
    case PARSE_ERROR_INVALID_CHARS:
        return "invalid characters (commands are uppercase A-Z, 0-9 and _)";
    case PARSE_ERROR_UNKNOWN:
        return "unknown command";
    default:
        return "invalid command";
    }
}
