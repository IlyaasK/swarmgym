CC ?= gcc
AR ?= ar
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -fno-strict-aliasing
CPPFLAGS := -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -D_LARGEFILE_SOURCE -Iinclude -Ivendor/libuv/include
LDFLAGS := -pthread -ldl -lrt

LIBUV_A := vendor/libuv/libuv.a
CONSUMER_O := build/consumer_pipeline.o
CONSUMER_A := build/libconsumer.a
PUBLIC_BIN := build/public_smoke

.PHONY: all libuv test clean

all: $(PUBLIC_BIN)

libuv: $(LIBUV_A)

$(LIBUV_A):
	$(MAKE) -C vendor/libuv CC="$(CC)" AR="$(AR)" CFLAGS="-O2 -std=c11 -Wall -Wextra -Wno-unused-parameter -fno-strict-aliasing"

$(CONSUMER_O): src/consumer_pipeline.c include/uv_neg_contract.h $(LIBUV_A)
	@mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -c src/consumer_pipeline.c -o $(CONSUMER_O)

$(CONSUMER_A): $(CONSUMER_O)
	rm -f $@
	$(AR) rcs $@ $^

$(PUBLIC_BIN): tests/run_public.c $(CONSUMER_A) $(LIBUV_A) include/uv_neg_contract.h
	@mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) tests/run_public.c $(CONSUMER_A) $(LIBUV_A) $(LDFLAGS) -o $@

test: $(PUBLIC_BIN)
	./$(PUBLIC_BIN)

clean:
	rm -rf build
	$(MAKE) -C vendor/libuv clean
