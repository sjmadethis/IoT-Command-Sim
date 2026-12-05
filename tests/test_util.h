/*
 * tests/test_util.h - Tiny assertion helpers shared by the test programs.
 */
#ifndef TEST_UTIL_H
#define TEST_UTIL_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_test_failures = 0;

#define CHECK(condition)                                                   \
    do {                                                                   \
        if (!(condition)) {                                                \
            (void)fprintf(stderr, "%s:%d: CHECK failed: %s\n",             \
                          __FILE__, __LINE__, #condition);                 \
            g_test_failures++;                                             \
        }                                                                  \
    } while (0)

static inline int test_make_temp_dir(char *out, size_t out_size)
{
    const char *tmp = getenv("TMPDIR");
    int written;
    int fd;

    if (tmp == NULL || tmp[0] == '\0') {
        tmp = "/tmp";
    }

    written = snprintf(out, out_size, "%s/agtech-test-XXXXXX", tmp);
    if (written < 0 || (size_t)written >= out_size) {
        return 0;
    }

    /* mkstemp() is POSIX; mkdtemp() is a Darwin extension hidden by
     * _POSIX_C_SOURCE, so reserve a unique name and turn it into a dir. */
    fd = mkstemp(out);
    if (fd < 0) {
        return 0;
    }
    (void)close(fd);
    if (unlink(out) != 0) {
        return 0;
    }
    return mkdir(out, 0700) == 0;
}

static inline int test_file_contains(const char *path, const char *needle)
{
    FILE *file = fopen(path, "r");
    char buffer[4096];
    size_t used = 0;
    size_t got;

    if (file == NULL) {
        return 0;
    }

    while ((got = fread(buffer + used, 1, sizeof buffer - 1 - used,
                        file)) > 0) {
        used += got;
        if (used + 1 == sizeof buffer) {
            buffer[used] = '\0';
            if (strstr(buffer, needle) != NULL) {
                (void)fclose(file);
                return 1;
            }
            used = 0;
        }
    }
    buffer[used] = '\0';
    (void)fclose(file);
    return strstr(buffer, needle) != NULL;
}

static inline int test_file_mode(const char *path)
{
    struct stat info;

    if (stat(path, &info) != 0) {
        return -1;
    }
    return (int)(info.st_mode & 0777);
}

static inline int test_finish(const char *name)
{
    if (g_test_failures != 0) {
        (void)fprintf(stderr, "%s: %d failure(s)\n",
                      name, g_test_failures);
        return 1;
    }
    (void)printf("%s: PASS\n", name);
    return 0;
}

#endif /* TEST_UTIL_H */
