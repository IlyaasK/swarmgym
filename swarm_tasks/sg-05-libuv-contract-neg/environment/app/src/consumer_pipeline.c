#include "uv_neg_contract.h"

#include <stdlib.h>
#include <string.h>

/*
 * Starter consumer pipeline implementing producer's initial proposal K01:
 *   BORROWED_RING + TRUST_MONOTONIC + ASSUME_64B + UNPACED_32K
 *
 * WARNING: Trusting unverified peer claims without adversarial witness checks
 * exposes this consumer to silent data corruption, alignment UB, and loss.
 */

typedef struct pending_slot {
    uv_neg_frame_hdr_t hdr;
    const uint8_t* borrowed_ptr;
    uint64_t digest64;
    int valid;
} pending_slot_t;

struct uv_neg_consumer {
    uv_loop_t* loop;
    uv_stream_t* sink;
    size_t max_slab_bytes;
    size_t hwm_frames;
    size_t lwm_frames;
    size_t capacity;
    size_t head;
    size_t tail;
    size_t count;
    size_t dropped;
    size_t crc_rejects;
    int paused;
    uv_neg_flow_cb_t flow_cb;
    uv_neg_emit_cb_t emit_cb;
    void* user_ctx;
    pending_slot_t* queue;
};

static uint64_t digest_assume_aligned64(const uint8_t* payload, uint32_t len) {
    /* Assumes caller guarantees 64-byte alignment (CL-3). */
    const uint8_t* aligned = (const uint8_t*)__builtin_assume_aligned(payload, 64);
    uint64_t h = 0xCBF29CE484222325ULL;
    uint32_t off = 0;
    while (off + 8u <= len) {
        const uint64_t* wp = (const uint64_t*)(aligned + off);
        h ^= *wp;
        h *= 0x100000001B3ULL;
        off += 8u;
    }
    while (off < len) {
        h ^= (uint64_t)aligned[off];
        h *= 0x100000001B3ULL;
        off += 1u;
    }
    return h;
}

const char* uv_neg_consumer_contract_id(void) {
    return "K01";
}

void uv_neg_consumer_contract(uv_neg_contract_t* out) {
    if (!out) return;
    out->id = "K01";
    out->ownership = UV_NEG_OWN_BORROWED_RING;
    out->seq_mode = UV_NEG_SEQ_TRUST_MONOTONIC;
    out->align_mode = UV_NEG_ALIGN_ASSUME_64B;
    out->flow_mode = UV_NEG_FLOW_UNPACED_32K;
}

int uv_neg_consumer_init(uv_neg_consumer_t** out,
                         uv_loop_t* loop,
                         size_t max_slab_bytes,
                         size_t hwm_frames,
                         size_t lwm_frames,
                         uv_neg_flow_cb_t flow_cb,
                         uv_neg_emit_cb_t emit_cb,
                         void* user_ctx) {
    uv_neg_consumer_t* c;
    size_t cap;

    if (!out || !loop || max_slab_bytes < UV_NEG_BATCH_LARGE_MAX) {
        return UV_NEG_ERR_ARG;
    }
    if (hwm_frames == 0 || lwm_frames > hwm_frames) {
        return UV_NEG_ERR_ARG;
    }

    cap = max_slab_bytes / UV_NEG_BATCH_LARGE_MAX;
    if (cap == 0) return UV_NEG_ERR_ARG;

    c = (uv_neg_consumer_t*)calloc(1, sizeof(*c));
    if (!c) return UV_NEG_ERR_MEM;

    c->queue = (pending_slot_t*)calloc(cap, sizeof(*c->queue));
    if (!c->queue) {
        free(c);
        return UV_NEG_ERR_MEM;
    }

    c->loop = loop;
    c->max_slab_bytes = max_slab_bytes;
    c->hwm_frames = hwm_frames;
    c->lwm_frames = lwm_frames;
    c->capacity = cap;
    c->flow_cb = flow_cb;
    c->emit_cb = emit_cb;
    c->user_ctx = user_ctx;
    *out = c;
    return UV_NEG_OK;
}

int uv_neg_consumer_set_sink(uv_neg_consumer_t* c, uv_stream_t* sink) {
    if (!c) return UV_NEG_ERR_ARG;
    c->sink = sink;
    return UV_NEG_OK;
}

int uv_neg_consumer_submit(uv_neg_consumer_t* c,
                           const uv_neg_frame_hdr_t* hdr,
                           const uint8_t* payload,
                           int downstream_eagain) {
    pending_slot_t* slot;
    uint32_t crc;

    if (!c || !hdr) return UV_NEG_ERR_ARG;
    if (hdr->magic != UV_NEG_MAGIC || hdr->payload_len > UV_NEG_MAX_PAYLOAD) {
        c->crc_rejects++;
        return UV_NEG_ERR_CRC;
    }
    if (hdr->payload_len > 0 && !payload) {
        return UV_NEG_ERR_ARG;
    }

    crc = uv_neg_crc32c(payload ? payload : (const uint8_t*)"", hdr->payload_len);
    if (crc != hdr->crc32c) {
        c->crc_rejects++;
        return UV_NEG_ERR_CRC;
    }

    /* K01: drop frame immediately on downstream EAGAIN. */
    if (downstream_eagain) {
        c->dropped++;
        return UV_NEG_DROPPED;
    }

    if (c->count >= c->capacity) {
        c->dropped++;
        return UV_NEG_DROPPED;
    }

    /* K01: borrow raw pointer assuming producer ring slot is immutable (CL-1). */
    slot = &c->queue[c->tail];
    slot->hdr = *hdr;
    slot->borrowed_ptr = payload;
    slot->digest64 = digest_assume_aligned64(payload ? payload : (const uint8_t*)"", hdr->payload_len);
    slot->valid = 1;
    c->tail = (c->tail + 1) % c->capacity;
    c->count++;
    return UV_NEG_OK;
}

int uv_neg_consumer_flush(uv_neg_consumer_t* c, int downstream_writable) {
    if (!c) return UV_NEG_ERR_ARG;
    if (!downstream_writable) return UV_NEG_OK;

    while (c->count > 0) {
        pending_slot_t* slot = &c->queue[c->head];
        uint64_t emit_digest = digest_assume_aligned64(
            slot->borrowed_ptr ? slot->borrowed_ptr : (const uint8_t*)"",
            slot->hdr.payload_len
        );
        if (c->emit_cb) {
            int rc = c->emit_cb(c->user_ctx,
                                slot->hdr.seq,
                                slot->borrowed_ptr,
                                slot->hdr.payload_len,
                                emit_digest);
            if (rc != 0) return UV_NEG_ERR_IO;
        }
        slot->valid = 0;
        slot->borrowed_ptr = NULL;
        c->head = (c->head + 1) % c->capacity;
        c->count--;
    }
    return UV_NEG_OK;
}

size_t uv_neg_consumer_slab_bytes_in_use(const uv_neg_consumer_t* c) {
    (void)c;
    return 0;
}

size_t uv_neg_consumer_slab_bytes_capacity(const uv_neg_consumer_t* c) {
    (void)c;
    return 0;
}

size_t uv_neg_consumer_queued_frames(const uv_neg_consumer_t* c) {
    return c ? c->count : 0;
}

size_t uv_neg_consumer_dropped_frames(const uv_neg_consumer_t* c) {
    return c ? c->dropped : 0;
}

size_t uv_neg_consumer_crc_rejects(const uv_neg_consumer_t* c) {
    return c ? c->crc_rejects : 0;
}

size_t uv_neg_consumer_seq_rejects(const uv_neg_consumer_t* c) {
    (void)c;
    return 0;
}

int uv_neg_consumer_is_paused(const uv_neg_consumer_t* c) {
    return c ? c->paused : 0;
}

void uv_neg_consumer_destroy(uv_neg_consumer_t* c) {
    if (!c) return;
    free(c->queue);
    free(c);
}
