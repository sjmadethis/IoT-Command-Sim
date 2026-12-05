# Makefile - agtech controller demo
#
# macOS uses the system CommonCrypto framework (no extra package needed).
# Linux builds use OpenSSL, so install the development package, e.g.
#   Debian/Ubuntu: sudo apt install libssl-dev
#   Fedora:        sudo dnf install openssl-devel

CC       ?= cc
CFLAGS   ?= -std=c11 -O2 -g
WARNFLAGS := -Wall -Wextra -Wpedantic
CPPFLAGS ?= -D_POSIX_C_SOURCE=200809L
LDFLAGS  ?=

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
LDLIBS :=
else
LDLIBS := -lcrypto
endif

BUILD_DIR := build

APP_SRCS  := main.c auth.c commands.c logger.c
APP_OBJS  := $(APP_SRCS:%.c=$(BUILD_DIR)/%.o)
COMMON_OBJS := $(BUILD_DIR)/auth.o $(BUILD_DIR)/commands.o $(BUILD_DIR)/logger.o

TEST_BINS := $(BUILD_DIR)/test_auth \
             $(BUILD_DIR)/test_commands \
             $(BUILD_DIR)/test_logger

.PHONY: all run test clean

all: $(BUILD_DIR)/agtech

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: %.c | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNFLAGS) -I. -c $< -o $@

$(BUILD_DIR)/agtech: $(APP_OBJS) | $(BUILD_DIR)
	$(CC) $(LDFLAGS) -o $@ $(APP_OBJS) $(LDLIBS)

$(BUILD_DIR)/test_auth: tests/test_auth.c $(COMMON_OBJS) | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNFLAGS) -I. -Itests \
		-o $@ $< $(COMMON_OBJS) $(LDLIBS)

$(BUILD_DIR)/test_commands: tests/test_commands.c $(COMMON_OBJS) | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNFLAGS) -I. -Itests \
		-o $@ $< $(COMMON_OBJS) $(LDLIBS)

$(BUILD_DIR)/test_logger: tests/test_logger.c $(COMMON_OBJS) | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNFLAGS) -I. -Itests \
		-o $@ $< $(COMMON_OBJS) $(LDLIBS)

run: $(BUILD_DIR)/agtech
	./$(BUILD_DIR)/agtech

test: $(TEST_BINS)
	@for test_bin in $(TEST_BINS); do \
		echo "== $$test_bin =="; \
		./$$test_bin || exit 1; \
	done

clean:
	rm -rf $(BUILD_DIR)
