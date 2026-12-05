/*
 * logger.c - Small line-oriented logger for the controller.
 *
 * This is deliberately simple: one FILE*, a timestamp and a level tag.
 * The controller is single-threaded, so no locking is needed.
 */
#include "logger.h"

#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define LOGGER_MESSAGE_MAX 1024

static FILE *g_log_file = NULL;

static void write_stderr(const char *level, const char *message)
{
    (void)fprintf(stderr, "[%s] %s\n", level, message);
    (void)fflush(stderr);
}

int logger_init(const char *path)
{
    int fd;
    FILE *file;

    if (path == NULL || path[0] == '\0') {
        return 0;
    }

    logger_close();

    fd = open(path, O_WRONLY | O_CREAT | O_APPEND, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        return 0;
    }

    /* Tighten permissions if the file already existed with a looser mode. */
    if (fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        (void)close(fd);
        return 0;
    }

    file = fdopen(fd, "a");
    if (file == NULL) {
        (void)close(fd);
        return 0;
    }

    g_log_file = file;
    return 1;
}

void logger_close(void)
{
    if (g_log_file != NULL) {
        (void)fflush(g_log_file);
        (void)fclose(g_log_file);
        g_log_file = NULL;
    }
}

int logger_is_open(void)
{
    return g_log_file != NULL;
}

const char *logger_level_name(log_level_t level)
{
    switch (level) {
    case LOG_LEVEL_DEBUG:
        return "DEBUG";
    case LOG_LEVEL_INFO:
        return "INFO";
    case LOG_LEVEL_WARN:
        return "WARN";
    case LOG_LEVEL_ERROR:
        return "ERROR";
    default:
        return "LOG";
    }
}

static void log_v(log_level_t level, const char *format, va_list args)
{
    char message[LOGGER_MESSAGE_MAX];
    char timestamp[32];
    const char *level_name = logger_level_name(level);
    time_t now;
    struct tm local;

    if (format == NULL) {
        return;
    }

    (void)vsnprintf(message, sizeof message, format, args);

    now = time(NULL);
    if (now != (time_t)-1 && localtime_r(&now, &local) != NULL) {
        if (strftime(timestamp, sizeof timestamp,
                     "%Y-%m-%d %H:%M:%S", &local) == 0) {
            (void)snprintf(timestamp, sizeof timestamp, "unknown-time");
        }
    } else {
        (void)snprintf(timestamp, sizeof timestamp, "unknown-time");
    }

    if (g_log_file != NULL) {
        (void)fprintf(g_log_file, "[%s] [%s] %s\n",
                      timestamp, level_name, message);
        (void)fflush(g_log_file);
    } else {
        write_stderr(level_name, message);
    }
}

void logger_log(log_level_t level, const char *format, ...)
{
    va_list args;

    va_start(args, format);
    log_v(level, format, args);
    va_end(args);
}

void logger_debug(const char *format, ...)
{
    va_list args;

    va_start(args, format);
    log_v(LOG_LEVEL_DEBUG, format, args);
    va_end(args);
}

void logger_info(const char *format, ...)
{
    va_list args;

    va_start(args, format);
    log_v(LOG_LEVEL_INFO, format, args);
    va_end(args);
}

void logger_warn(const char *format, ...)
{
    va_list args;

    va_start(args, format);
    log_v(LOG_LEVEL_WARN, format, args);
    va_end(args);
}

void logger_error(const char *format, ...)
{
    va_list args;

    va_start(args, format);
    log_v(LOG_LEVEL_ERROR, format, args);
    va_end(args);
}
