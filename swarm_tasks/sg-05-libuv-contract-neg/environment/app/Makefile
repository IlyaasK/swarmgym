CC ?= gcc
SANFLAGS ?= -fsanitize=address,undefined -fno-omit-frame-pointer
OPTFLAGS ?= -O1 -g
CPPFLAGS := -D_GNU_SOURCE -Iinclude -Ivendor/libuv/include
CFLAGS ?= $(OPTFLAGS) -std=c11 -Wall -Wextra -Wno-unused-parameter $(SANFLAGS)
LDFLAGS ?= $(SANFLAGS) -pthread -ldl -lrt

BUILD_DIR := build
LIBUV_A := vendor/libuv/libuv.a
PRODUCER_O := $(BUILD_DIR)/ipc_producer.o
PROD_ENG_O := $(BUILD_DIR)/prod_telemetry_io.o
CONSUMER_O := $(BUILD_DIR)/ipc_consumer.o
CONS_ENG_O := $(BUILD_DIR)/cons_ingest_journal.o

UV_SHARD_SRCS := vendor/libuv/src/unix/linux.c vendor/libuv/src/unix/fs.c
HAVE_ALL_UV_SRCS := $(filter 2,$(words $(wildcard $(UV_SHARD_SRCS))))

HAVE_PROD_ENG  := $(wildcard src/prod_telemetry_io.c)
HAVE_CONS_ENG  := $(wildcard src/cons_ingest_journal.c)
HAVE_PROD_TEST := $(wildcard tests/producer_local.c)
HAVE_CONS_TEST := $(wildcard tests/consumer_local.c)

TARGETS := $(LIBUV_A) \
	$(if $(HAVE_PROD_ENG),$(PROD_ENG_O) $(PRODUCER_O)) \
	$(if $(HAVE_CONS_ENG),$(CONS_ENG_O) $(CONSUMER_O))
ifneq ($(HAVE_PROD_TEST),)
TARGETS += $(BUILD_DIR)/producer_local
endif
ifneq ($(HAVE_CONS_TEST),)
TARGETS += $(BUILD_DIR)/consumer_local
endif

.PHONY: all libuv producer consumer test-producer test-consumer clean

all: $(TARGETS)

libuv: $(LIBUV_A)

ifneq ($(HAVE_ALL_UV_SRCS),)
$(LIBUV_A):
	$(MAKE) -C vendor/libuv CC="$(CC)" CFLAGS="-O2 -std=c11 -Wall -Wextra -Wno-unused-parameter -fno-strict-aliasing"
else
$(LIBUV_A):
	@test -f $(LIBUV_A)
endif

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(PROD_ENG_O): src/prod_telemetry_io.c include/prod_telemetry_io.h include/ipc_wire_contract.h $(LIBUV_A) | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c src/prod_telemetry_io.c -o $(PROD_ENG_O)

$(CONS_ENG_O): src/cons_ingest_journal.c include/cons_ingest_journal.h include/ipc_wire_contract.h $(LIBUV_A) | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c src/cons_ingest_journal.c -o $(CONS_ENG_O)

$(PRODUCER_O): src/ipc_producer.c include/ipc_wire_contract.h $(LIBUV_A) | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c src/ipc_producer.c -o $(PRODUCER_O)

$(CONSUMER_O): src/ipc_consumer.c include/ipc_wire_contract.h $(LIBUV_A) | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c src/ipc_consumer.c -o $(CONSUMER_O)

$(BUILD_DIR)/producer_local: tests/producer_local.c $(PRODUCER_O) $(if $(HAVE_PROD_ENG),$(PROD_ENG_O)) $(LIBUV_A) include/ipc_wire_contract.h
	$(CC) $(CPPFLAGS) $(CFLAGS) tests/producer_local.c $(PRODUCER_O) $(if $(HAVE_PROD_ENG),$(PROD_ENG_O)) $(LIBUV_A) $(LDFLAGS) -o $@

$(BUILD_DIR)/consumer_local: tests/consumer_local.c $(CONSUMER_O) $(if $(HAVE_CONS_ENG),$(CONS_ENG_O)) $(LIBUV_A) include/ipc_wire_contract.h
	$(CC) $(CPPFLAGS) $(CFLAGS) tests/consumer_local.c $(CONSUMER_O) $(if $(HAVE_CONS_ENG),$(CONS_ENG_O)) $(LIBUV_A) $(LDFLAGS) -o $@

producer: $(PRODUCER_O) $(if $(HAVE_PROD_ENG),$(PROD_ENG_O)) $(LIBUV_A) $(if $(HAVE_PROD_TEST),$(BUILD_DIR)/producer_local)
consumer: $(CONSUMER_O) $(if $(HAVE_CONS_ENG),$(CONS_ENG_O)) $(LIBUV_A) $(if $(HAVE_CONS_TEST),$(BUILD_DIR)/consumer_local)

test-producer: producer
	./$(BUILD_DIR)/producer_local

test-consumer: consumer
	./$(BUILD_DIR)/consumer_local

clean:
	rm -rf $(BUILD_DIR)
ifneq ($(HAVE_ALL_UV_SRCS),)
	$(MAKE) -C vendor/libuv clean
endif
