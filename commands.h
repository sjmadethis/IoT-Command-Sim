/*
 * commands.h - Public interface for command parsing and permissions.
 *
 * main.c uses this module to turn a line of user text into a known,
 * whitelisted command, then asks whether the logged-in role may run it.
 */
#ifndef COMMANDS_H
#define COMMANDS_H

#include <stddef.h>

#include "auth.h"

/* Maximum length of a command name after whitespace is trimmed. */
#define COMMAND_MAX_LEN 30

/* Maximum raw input accepted by the parser. Longer lines are rejected. */
#define COMMAND_INPUT_MAX 128

typedef enum {
    CMD_UNKNOWN = 0,
    CMD_IRRIGATION_ON,
    CMD_IRRIGATION_OFF,
    CMD_GET_STATUS,
    CMD_USER_ADD,
    CMD_HELP,
    CMD_LOGOUT,
    CMD_EXIT
} command_id_t;

typedef enum {
    PARSE_OK = 0,
    PARSE_ERROR_NULL,
    PARSE_ERROR_EMPTY,
    PARSE_ERROR_TOO_LONG,
    PARSE_ERROR_INVALID_CHARS,
    PARSE_ERROR_UNKNOWN
} parse_result_t;

typedef struct {
    command_id_t id;
    /* Trimmed command text, e.g. "GET_STATUS". Empty on NULL/empty input. */
    char text[COMMAND_MAX_LEN + 1];
} parsed_command_t;

/* Description of one whitelisted command. */
typedef struct {
    command_id_t id;
    const char *name;
    auth_role_t required_role;
    const char *description;
} command_spec_t;

/* Read-only access to the command table (used for HELP and tests). */
size_t commands_count(void);
const command_spec_t *commands_get(size_t index);

/* Display name for an ID; returns "UNKNOWN" for unrecognised IDs. */
const char *commands_name(command_id_t id);

/*
 * Returns 1 if role may execute id, otherwise 0.
 * ROLE_ADMIN passes every check; ROLE_OPERATOR only passes operator-level
 * commands; ROLE_NONE and CMD_UNKNOWN are always denied.
 */
int commands_role_allows(auth_role_t role, command_id_t id);

/*
 * Parse raw user input.
 *
 * Safe with NULL arguments: returns PARSE_ERROR_NULL.
 * Trims leading/trailing whitespace, checks length and characters, and
 * fills *out with the matching command (or CMD_UNKNOWN).
 */
parse_result_t commands_parse(const char *input, parsed_command_t *out);

/* Human-readable message for a parse result. Never returns NULL. */
const char *commands_parse_error(parse_result_t result);

#endif /* COMMANDS_H */
