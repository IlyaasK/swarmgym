CC ?= gcc
AR ?= ar
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wno-unused-parameter -fno-strict-aliasing
CPPFLAGS += -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -D_LARGEFILE_SOURCE -Iinclude -Isrc

SRCS := \
	src/alloc.c \
	src/fs-common.c \
	src/fs-poll.c \
	src/idna.c \
	src/inet.c \
	src/net-common.c \
	src/random.c \
	src/strscpy.c \
	src/strtok.c \
	src/thread-common.c \
	src/threadpool.c \
	src/timer.c \
	src/uv-common.c \
	src/uv-data-getter-setters.c \
	src/version.c \
	src/unix/async.c \
	src/unix/core.c \
	src/unix/dl.c \
	src/unix/fs.c \
	src/unix/getaddrinfo.c \
	src/unix/getnameinfo.c \
	src/unix/loop-watcher.c \
	src/unix/loop.c \
	src/unix/pipe.c \
	src/unix/poll.c \
	src/unix/process.c \
	src/unix/random-devurandom.c \
	src/unix/signal.c \
	src/unix/stream.c \
	src/unix/tcp.c \
	src/unix/thread.c \
	src/unix/tty.c \
	src/unix/udp.c \
	src/unix/linux.c \
	src/unix/proctitle.c \
	src/unix/procfs-exepath.c \
	src/unix/random-getrandom.c \
	src/unix/random-sysctl-linux.c

OBJ_DIR ?= build
OBJS := $(patsubst %.c,$(OBJ_DIR)/%.o,$(SRCS))

.PHONY: all clean

all: libuv.a

libuv.a: $(OBJS)
	rm -f $@
	$(AR) rcs $@ $^

$(OBJ_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

clean:
	rm -rf $(OBJ_DIR) libuv.a
