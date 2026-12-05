#include "commands.h"
#include "test_util.h"

#include <string.h>

int main(void)
{
    parsed_command_t command;
    char too_long[COMMAND_INPUT_MAX + 2];

    CHECK(commands_count() > 0);
    CHECK(commands_get(commands_count()) == NULL);
    CHECK(strcmp(commands_name(CMD_UNKNOWN), "UNKNOWN") == 0);

    CHECK(commands_parse(NULL, &command) == PARSE_ERROR_NULL);
    CHECK(commands_parse("", &command) == PARSE_ERROR_EMPTY);
    CHECK(commands_parse("   \t\r\n", &command) == PARSE_ERROR_EMPTY);

    CHECK(commands_parse("  IRRIGATION_ON  ", &command) == PARSE_OK);
    CHECK(command.id == CMD_IRRIGATION_ON);
    CHECK(strcmp(command.text, "IRRIGATION_ON") == 0);

    CHECK(commands_parse("irrigation_on", &command) ==
          PARSE_ERROR_INVALID_CHARS);
    CHECK(commands_parse("IRRIGATION ON", &command) ==
          PARSE_ERROR_INVALID_CHARS);
    CHECK(commands_parse("IRRIGATION;OFF", &command) ==
          PARSE_ERROR_INVALID_CHARS);
    CHECK(commands_parse("DANCE", &command) == PARSE_ERROR_UNKNOWN);

    memset(too_long, 'A', COMMAND_INPUT_MAX + 1);
    too_long[COMMAND_INPUT_MAX + 1] = '\0';
    CHECK(commands_parse(too_long, &command) == PARSE_ERROR_TOO_LONG);

    CHECK(strcmp(commands_parse_error(PARSE_OK), "ok") == 0);
    CHECK(commands_parse_error(PARSE_ERROR_EMPTY) != NULL);
    CHECK(commands_parse_error((parse_result_t)999) != NULL);

    CHECK(commands_role_allows(ROLE_ADMIN, CMD_IRRIGATION_ON));
    CHECK(commands_role_allows(ROLE_OPERATOR, CMD_IRRIGATION_ON));
    CHECK(commands_role_allows(ROLE_ADMIN, CMD_USER_ADD));
    CHECK(!commands_role_allows(ROLE_OPERATOR, CMD_USER_ADD));
    CHECK(!commands_role_allows(ROLE_NONE, CMD_HELP));
    CHECK(!commands_role_allows(ROLE_ADMIN, CMD_UNKNOWN));
    CHECK(!commands_role_allows(ROLE_ADMIN, (command_id_t)999));

    return test_finish("test_commands");
}
