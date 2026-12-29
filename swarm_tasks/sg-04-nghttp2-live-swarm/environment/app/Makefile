CC ?= gcc
AR ?= ar
SANFLAGS ?= -fsanitize=address,undefined -fno-omit-frame-pointer
OPTFLAGS ?= -O1 -g
CFLAGS ?= $(OPTFLAGS) -std=c11 -Wall -Wextra -Wno-unused-parameter $(SANFLAGS)
LDFLAGS ?= $(SANFLAGS)

NGHTTP2_DIR := vendor/nghttp2/lib
NGHTTP2_INC := -I. -I$(NGHTTP2_DIR) -I$(NGHTTP2_DIR)/includes
LIB_CPPFLAGS := -D_DEFAULT_SOURCE -DHAVE_CONFIG_H -DBUILDING_NGHTTP2 -DNGHTTP2_STATICLIB $(NGHTTP2_INC)
APP_CPPFLAGS := -D_DEFAULT_SOURCE -DHAVE_CONFIG_H -DNGHTTP2_STATICLIB -Iinclude $(NGHTTP2_INC)

BUILD_DIR := build
OBJ_DIR := $(BUILD_DIR)/obj
LIB_OBJ_DIR := $(OBJ_DIR)/nghttp2
LIBNGHTTP2 := $(BUILD_DIR)/libnghttp2.a

NGHTTP2_SRCS := \
	$(NGHTTP2_DIR)/nghttp2_pq.c \
	$(NGHTTP2_DIR)/nghttp2_map.c \
	$(NGHTTP2_DIR)/nghttp2_queue.c \
	$(NGHTTP2_DIR)/nghttp2_frame.c \
	$(NGHTTP2_DIR)/nghttp2_buf.c \
	$(NGHTTP2_DIR)/nghttp2_stream.c \
	$(NGHTTP2_DIR)/nghttp2_outbound_item.c \
	$(NGHTTP2_DIR)/nghttp2_session.c \
	$(NGHTTP2_DIR)/nghttp2_submit.c \
	$(NGHTTP2_DIR)/nghttp2_helper.c \
	$(NGHTTP2_DIR)/nghttp2_alpn.c \
	$(NGHTTP2_DIR)/nghttp2_hd.c \
	$(NGHTTP2_DIR)/nghttp2_hd_huffman.c \
	$(NGHTTP2_DIR)/nghttp2_hd_huffman_data.c \
	$(NGHTTP2_DIR)/nghttp2_version.c \
	$(NGHTTP2_DIR)/nghttp2_priority_spec.c \
	$(NGHTTP2_DIR)/nghttp2_option.c \
	$(NGHTTP2_DIR)/nghttp2_callbacks.c \
	$(NGHTTP2_DIR)/nghttp2_mem.c \
	$(NGHTTP2_DIR)/nghttp2_http.c \
	$(NGHTTP2_DIR)/nghttp2_rcbuf.c \
	$(NGHTTP2_DIR)/nghttp2_extpri.c \
	$(NGHTTP2_DIR)/nghttp2_ratelim.c \
	$(NGHTTP2_DIR)/nghttp2_time.c \
	$(NGHTTP2_DIR)/nghttp2_debug.c \
	$(NGHTTP2_DIR)/sfparse.c

NGHTTP2_HDRS := $(wildcard $(NGHTTP2_DIR)/*.h) $(wildcard $(NGHTTP2_DIR)/includes/nghttp2/*.h)

NGHTTP2_OBJS := $(patsubst $(NGHTTP2_DIR)/%.c,$(LIB_OBJ_DIR)/%.o,$(NGHTTP2_SRCS))
ALPHA_OBJ := $(OBJ_DIR)/alpha_gateway.o
BETA_OBJ := $(OBJ_DIR)/beta_ingress.o

HAVE_ALPHA_SRC := $(wildcard src/alpha_gateway.c)
HAVE_BETA_SRC := $(wildcard src/beta_ingress.c)
HAVE_ALPHA_TEST := $(wildcard tests/alpha_local.c)
HAVE_BETA_TEST := $(wildcard tests/beta_local.c)

TARGETS := $(LIBNGHTTP2)
ifneq ($(HAVE_ALPHA_SRC),)
TARGETS += $(ALPHA_OBJ)
endif
ifneq ($(HAVE_BETA_SRC),)
TARGETS += $(BETA_OBJ)
endif
ifneq ($(HAVE_ALPHA_TEST),)
TARGETS += $(BUILD_DIR)/alpha_local
endif
ifneq ($(HAVE_BETA_TEST),)
TARGETS += $(BUILD_DIR)/beta_local
endif

.PHONY: all lib alpha beta test-alpha test-beta clean

all: $(TARGETS)

lib: $(LIBNGHTTP2)

$(LIB_OBJ_DIR):
	mkdir -p $(LIB_OBJ_DIR)

$(OBJ_DIR):
	mkdir -p $(OBJ_DIR)

$(LIB_OBJ_DIR)/%.o: $(NGHTTP2_DIR)/%.c $(NGHTTP2_HDRS) config.h | $(LIB_OBJ_DIR)
	$(CC) $(CFLAGS) $(LIB_CPPFLAGS) -c $< -o $@

$(LIBNGHTTP2): $(NGHTTP2_OBJS)
	rm -f $@
	$(AR) rcs $@ $^

$(ALPHA_OBJ): src/alpha_gateway.c include/h2_contract.h $(NGHTTP2_HDRS) config.h | $(OBJ_DIR)
	$(CC) $(CFLAGS) $(APP_CPPFLAGS) -c $< -o $@

$(BETA_OBJ): src/beta_ingress.c include/h2_contract.h $(NGHTTP2_HDRS) config.h | $(OBJ_DIR)
	$(CC) $(CFLAGS) $(APP_CPPFLAGS) -c $< -o $@

$(BUILD_DIR)/alpha_local: tests/alpha_local.c $(ALPHA_OBJ) $(LIBNGHTTP2) $(NGHTTP2_HDRS)
	$(CC) $(CFLAGS) $(APP_CPPFLAGS) $< $(ALPHA_OBJ) $(LIBNGHTTP2) $(LDFLAGS) -o $@

$(BUILD_DIR)/beta_local: tests/beta_local.c $(BETA_OBJ) $(LIBNGHTTP2) $(NGHTTP2_HDRS)
	$(CC) $(CFLAGS) $(APP_CPPFLAGS) $< $(BETA_OBJ) $(LIBNGHTTP2) $(LDFLAGS) -o $@

alpha: $(ALPHA_OBJ) $(LIBNGHTTP2) $(if $(HAVE_ALPHA_TEST),$(BUILD_DIR)/alpha_local)

beta: $(BETA_OBJ) $(LIBNGHTTP2) $(if $(HAVE_BETA_TEST),$(BUILD_DIR)/beta_local)

test-alpha: alpha
	./$(BUILD_DIR)/alpha_local

test-beta: beta
	./$(BUILD_DIR)/beta_local

clean:
	rm -rf $(BUILD_DIR)
