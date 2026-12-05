/*
 * logger.h - Minimal append-only application logger.
 *
 * Log files are opened with mode 0600. If logger_init() has not been called
 * (or failed), messages fall back to stderr so errors are never silent.
 */
#ifndef LOGGER_H
#define LOGGER_H

#include <stddef.h>

#define LOGGER_PATH_MAX 512

typedef enum {
    LOG_LEVEL_DEBUG = 0,
    LOG_LEVEL_INFO,
    LOG_LEVEL_WARN,
    LOG_LEVEL_ERROR
} log_level_t;

/* Open path for appending. Returns 1 on success, 0 on failure. */
int logger_init(const char *path);

/* Flush and close the current log. Safe to call more than once. */
void logger_close(void);

/* 1 if a log file is open, otherwise 0. */
int logger_is_open(void);

/* Write one line. Never pass passwords or other secrets here. */
void logger_log(log_level_t level, const char *format, ...);

void logger_debug(const char *format, ...);
void logger_info(const char *format, ...);
void logger_warn(const char *format, ...);
void logger_error(const char *format, ...);

/* Human-readable level name, e.g. "INFO". Never NULL. */
const char *logger_level_name(log_level_t level);

#endif /* LOGGER_H */
