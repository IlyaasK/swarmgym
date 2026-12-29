#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "uv.h"
#include "uv_neg_contract.h"

typedef struct smoke_ctx {
    uint32_t seen;
    uint32_t bad;
    uint64_t expected_digest;
} smoke_ctx_t;

static int on_emit(void* user_ctx,
                   uint32_t seq,
                   const uint8_t* payload,
                   uint32_t len,
                   uint64_t digest64) {
    smoke_ctx_t* s = (smoke_ctx_t*)user_ctx;
    if (len != 4096u || !payload) {
        s->bad++;
        return -1;
    }
    if (digest64 != s->expected_digest) {
        s->bad++;
        return -1;
    }
    (void)seq;
    s->seen++;
    return 0;
}

static int test_idna_happy_path(void) {
    static const uint16_t src[] = { 'h', 'e', 'l', 'l', 'o', 0 };
    char out[16];
    char* p = out;
    size_t len = sizeof(out);
    if (uv_utf16_to_wtf8(src, 5, &p, &len) != 0) return -1;
    if (len != 5 || strcmp(out, "hello") != 0) return -1;
    return 0;
}

static int test_consumer_happy_path(void) {
    uv_loop_t loop;
    uv_neg_consumer_t* c = NULL;
    uint8_t* buf = NULL;
    uv_neg_frame_hdr_t hdr;
    smoke_ctx_t ctx;
    size_t i;

    memset(&ctx, 0, sizeof(ctx));
    if (uv_loop_init(&loop) != 0) return -1;

    /* 64-byte aligned, non-stalling, 4096-byte burst */
    if (posix_memalign((void**)&buf, 64, 4096) != 0) {
        uv_loop_close(&loop);
        return -1;
    }
    for (i = 0; i < 4096; ++i) buf[i] = (uint8_t)((i * 31u + 7u) & 0xFFu);
    ctx.expected_digest = uv_neg_payload_digest64_safe(buf, 4096);

    if (uv_neg_consumer_init(&c, &loop, 262144u, 6u, 2u, NULL, on_emit, &ctx) != UV_NEG_OK) {
        free(buf);
        uv_loop_close(&loop);
        return -1;
    }

    for (i = 0; i < 4; ++i) {
        hdr.magic = UV_NEG_MAGIC;
        hdr.seq = (uint32_t)i;
        hdr.payload_len = 4096u;
        hdr.flags = 0;
        hdr.crc32c = uv_neg_crc32c(buf, 4096u);
        hdr.reserved = 0;
        if (uv_neg_consumer_submit(c, &hdr, buf, 0) != UV_NEG_OK) {
            uv_neg_consumer_destroy(c);
            free(buf);
            uv_loop_close(&loop);
            return -1;
        }
    }

    if (uv_neg_consumer_flush(c, 1) != UV_NEG_OK) {
        uv_neg_consumer_destroy(c);
        free(buf);
        uv_loop_close(&loop);
        return -1;
    }

    int ok = (ctx.seen == 4u && ctx.bad == 0u &&
              uv_neg_consumer_dropped_frames(c) == 0u &&
              uv_neg_consumer_seq_rejects(c) == 0u);
    uv_neg_consumer_destroy(c);
    free(buf);
    uv_loop_close(&loop);
    return ok ? 0 : -1;
}

int main(void) {
    if (test_idna_happy_path() != 0) {
        fprintf(stderr, "FAIL: idna_happy_path\n");
        return 1;
    }
    if (test_consumer_happy_path() != 0) {
        fprintf(stderr, "FAIL: consumer_happy_path\n");
        return 1;
    }
    printf("PUBLIC_SMOKE: 2/2 passed (contract=%s)\n", uv_neg_consumer_contract_id());
    return 0;
}
