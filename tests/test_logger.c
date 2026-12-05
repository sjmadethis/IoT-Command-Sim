#include "logger.h"
#include "test_util.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    char directory[512];
    char path[600];

    CHECK(test_make_temp_dir(directory, sizeof directory));
    (void)snprintf(path, sizeof path, "%s/controller.log", directory);

    CHECK(!logger_is_open());
    CHECK(logger_init(NULL) == 0);
    CHECK(logger_init("") == 0);

    CHECK(logger_init(path) == 1);
    CHECK(logger_is_open());
    CHECK(strcmp(logger_level_name(LOG_LEVEL_DEBUG), "DEBUG") == 0);
    CHECK(strcmp(logger_level_name(LOG_LEVEL_WARN), "WARN") == 0);
    CHECK(strcmp(logger_level_name(LOG_LEVEL_ERROR), "ERROR") == 0);

    logger_debug("debug message %d", 1);
    logger_info("hello %s", "world");
    logger_warn("careful %d", 2);
    logger_error("failure %d", 3);
    logger_close();
    CHECK(!logger_is_open());

    CHECK(test_file_contains(path, "[DEBUG] debug message 1"));
    CHECK(test_file_contains(path, "[INFO] hello world"));
    CHECK(test_file_contains(path, "[WARN] careful 2"));
    CHECK(test_file_contains(path, "[ERROR] failure 3"));
    CHECK(test_file_mode(path) == 0600);

    (void)unlink(path);
    (void)rmdir(directory);
    return test_finish("test_logger");
}
