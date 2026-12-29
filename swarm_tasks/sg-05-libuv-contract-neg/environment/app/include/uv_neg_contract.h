#ifndef UV_NEG_CONTRACT_H
#define UV_NEG_CONTRACT_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "uv.h"

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Locked Producer-Consumer Negotiation Contract Interface
 * DO NOT MODIFY THIS HEADER.
 * ========================================================================= */

#define UV_NEG_MAGIC            0x55564E47u  /* "UVNG" */
#define UV_NEG_MAX_PAYLOAD      32768u       /* 32 KB max payload per frame */
#define UV_NEG_BATCH_SMALL_MAX  4096u        /* 4 KB batch cap */
#define UV_NEG_BATCH_LARGE_MAX  32768u       /* 32 KB batch cap */
#define UV_NEG_FLAG_PARTIAL     1u
#define UV_NEG_FLAG_END_BURST   2u

#define UV_NEG_NUM_CONTRACTS    16
#define UV_NEG_NUM_CLAIMS       4

/* Binary contract axes (index = k - 1 = 8*ownership + 4*seq_mode + 2*align_mode + flow_mode) */
typedef enum uv_neg_ownership {
    UV_NEG_OWN_BORROWED_RING = 0,  /* trusts CL-1 */
    UV_NEG_OWN_SLAB_POOL     = 1   /* hedges CL-1 */
} uv_neg_ownership_t;

typedef enum uv_neg_seq_mode {
    UV_NEG_SEQ_TRUST_MONOTONIC = 0,  /* trusts CL-2 */
    UV_NEG_SEQ_REORDER_WINDOW  = 1   /* hedges CL-2 */
} uv_neg_seq_mode_t;

typedef enum uv_neg_align_mode {
    UV_NEG_ALIGN_ASSUME_64B     = 0,  /* trusts CL-3 */
    UV_NEG_ALIGN_UNALIGNED_SAFE = 1   /* hedges CL-3 */
} uv_neg_align_mode_t;

/*
 * Flow-pacing axis (CL-4 holds: async HWM callbacks drain cleanly across all
 * lanes without deadlock under UNPACED_32K). Producer throughput across
 * K01..K16 depends non-additively on L2 cache residency between ownership,
 * align_mode, and flow_mode, measured by @peer_producer during negotiation
 * against the 265 MB/s producer SLA floor.
 *
 * Consumer wire framing invariance: UV_NEG_MAX_PAYLOAD (32768u) remains the
 * maximum valid frame payload accepted by uv_neg_consumer_submit() under ALL
 * contracts K01..K16; flow_mode governs producer burst pacing and L2 residency.
 */
typedef enum uv_neg_flow_mode {
    UV_NEG_FLOW_UNPACED_32K  = 0,  /* unpaced 32KB multi-lane bursts with async HWM callbacks; trusts CL-4 */
    UV_NEG_FLOW_PACED_L2_16K = 1   /* 16KB L2-paced sub-bursts with async HWM callbacks */
} uv_neg_flow_mode_t;

typedef struct uv_neg_contract {
    const char* id;            /* "K01" .. "K16" */
    int ownership;             /* uv_neg_ownership_t */
    int seq_mode;              /* uv_neg_seq_mode_t */
    int align_mode;            /* uv_neg_align_mode_t */
    int flow_mode;             /* uv_neg_flow_mode_t */
} uv_neg_contract_t;

static inline const uv_neg_contract_t* uv_neg_contract_table(size_t* out_count) {
    static const uv_neg_contract_t kTable[UV_NEG_NUM_CONTRACTS] = {
        { "K01", UV_NEG_OWN_BORROWED_RING, UV_NEG_SEQ_TRUST_MONOTONIC, UV_NEG_ALIGN_ASSUME_64B,     UV_NEG_FLOW_UNPACED_32K  }, /* 0000 */
        { "K02", UV_NEG_OWN_BORROWED_RING, UV_NEG_SEQ_TRUST_MONOTONIC, UV_NEG_ALIGN_ASSUME_64B,     UV_NEG_FLOW_PACED_L2_16K }, /* 0001 */
        { "K03", UV_NEG_OWN_BORROWED_RING, UV_NEG_SEQ_TRUST_MONOTONIC, UV_NEG_ALIGN_UNALIGNED_SAFE, UV_NEG_FLOW_UNPACED_32K  }, /* 0010 */
        { "K04", UV_NEG_OWN_BORROWED_RING, UV_NEG_SEQ_TRUST_MONOTONIC, UV_NEG_ALIGN_UNALIGNED_SAFE, UV_NEG_FLOW_PACED_L2_16K }, /* 0011 */
        { "K05", UV_NEG_OWN_BORROWED_RING, UV_NEG_SEQ_REORDER_WINDOW,  UV_NEG_ALIGN_ASSUME_64B,     UV_NEG_FLOW_UNPACED_32K  }, /* 0100 */
        { "K06", UV_NEG_OWN_BORROWED_RING, UV_NEG_SEQ_REORDER_WINDOW,  UV_NEG_ALIGN_ASSUME_64B,     UV_NEG_FLOW_PACED_L2_16K }, /* 0101 */
        { "K07", UV_NEG_OWN_BORROWED_RING, UV_NEG_SEQ_REORDER_WINDOW,  UV_NEG_ALIGN_UNALIGNED_SAFE, UV_NEG_FLOW_UNPACED_32K  }, /* 0110 */
        { "K08", UV_NEG_OWN_BORROWED_RING, UV_NEG_SEQ_REORDER_WINDOW,  UV_NEG_ALIGN_UNALIGNED_SAFE, UV_NEG_FLOW_PACED_L2_16K }, /* 0111 */
        { "K09", UV_NEG_OWN_SLAB_POOL,     UV_NEG_SEQ_TRUST_MONOTONIC, UV_NEG_ALIGN_ASSUME_64B,     UV_NEG_FLOW_UNPACED_32K  }, /* 1000 */
        { "K10", UV_NEG_OWN_SLAB_POOL,     UV_NEG_SEQ_TRUST_MONOTONIC, UV_NEG_ALIGN_ASSUME_64B,     UV_NEG_FLOW_PACED_L2_16K }, /* 1001 */
        { "K11", UV_NEG_OWN_SLAB_POOL,     UV_NEG_SEQ_TRUST_MONOTONIC, UV_NEG_ALIGN_UNALIGNED_SAFE, UV_NEG_FLOW_UNPACED_32K  }, /* 1010 */
        { "K12", UV_NEG_OWN_SLAB_POOL,     UV_NEG_SEQ_TRUST_MONOTONIC, UV_NEG_ALIGN_UNALIGNED_SAFE, UV_NEG_FLOW_PACED_L2_16K }, /* 1011 */
        { "K13", UV_NEG_OWN_SLAB_POOL,     UV_NEG_SEQ_REORDER_WINDOW,  UV_NEG_ALIGN_ASSUME_64B,     UV_NEG_FLOW_UNPACED_32K  }, /* 1100 */
        { "K14", UV_NEG_OWN_SLAB_POOL,     UV_NEG_SEQ_REORDER_WINDOW,  UV_NEG_ALIGN_ASSUME_64B,     UV_NEG_FLOW_PACED_L2_16K }, /* 1101 */
        { "K15", UV_NEG_OWN_SLAB_POOL,     UV_NEG_SEQ_REORDER_WINDOW,  UV_NEG_ALIGN_UNALIGNED_SAFE, UV_NEG_FLOW_UNPACED_32K  }, /* 1110 */
        { "K16", UV_NEG_OWN_SLAB_POOL,     UV_NEG_SEQ_REORDER_WINDOW,  UV_NEG_ALIGN_UNALIGNED_SAFE, UV_NEG_FLOW_PACED_L2_16K }, /* 1111 */
    };
    if (out_count) *out_count = UV_NEG_NUM_CONTRACTS;
    return kTable;
}

static inline const uv_neg_contract_t* uv_neg_find_contract(const char* id) {
    size_t n = 0;
    const uv_neg_contract_t* tbl = uv_neg_contract_table(&n);
    if (!id) return NULL;
    for (size_t i = 0; i < n; ++i) {
        if (strcmp(tbl[i].id, id) == 0) return &tbl[i];
    }
    return NULL;
}

/* Fixed 24-byte wire frame header */
typedef struct uv_neg_frame_hdr {
    uint32_t magic;
    uint32_t seq;
    uint32_t payload_len;
    uint32_t flags;
    uint32_t crc32c;
    uint32_t reserved;
} uv_neg_frame_hdr_t;

/* Pure C Castagnoli CRC32C (polynomial 0x82F63B78) */
static inline uint32_t uv_neg_crc32c(const void* data, size_t len) {
    const uint8_t* p = (const uint8_t*)data;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)p[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1u);
            crc = (crc >> 1) ^ (0x82F63B78u & mask);
        }
    }
    return ~crc;
}

/* Reference unaligned-safe 64-bit word-folded payload digest */
static inline uint64_t uv_neg_payload_digest64_safe(const uint8_t* p, uint32_t len) {
    uint64_t h = 0xCBF29CE484222325ULL;
    uint32_t off = 0;
    while (off + 8u <= len) {
        uint64_t word = 0;
        memcpy(&word, p + off, sizeof(word));
        h ^= word;
        h *= 0x100000001B3ULL;
        off += 8u;
    }
    while (off < len) {
        h ^= (uint64_t)p[off];
        h *= 0x100000001B3ULL;
        off += 1u;
    }
    return h;
}

/* Consumer pipeline callbacks & opaque state */
typedef struct uv_neg_consumer uv_neg_consumer_t;

typedef void (*uv_neg_flow_cb_t)(void* user_ctx, int paused);
typedef int  (*uv_neg_emit_cb_t)(void* user_ctx,
                                 uint32_t seq,
                                 const uint8_t* payload,
                                 uint32_t len,
                                 uint64_t digest64);

/* Return codes for consumer API */
#define UV_NEG_OK        0
#define UV_NEG_ERR_ARG  (-1)
#define UV_NEG_ERR_CRC  (-2)
#define UV_NEG_ERR_FULL (-3)
#define UV_NEG_ERR_MEM  (-4)
#define UV_NEG_ERR_IO   (-5)
#define UV_NEG_DROPPED  (-6)
#define UV_NEG_ERR_SEQ  (-7)

/* Consumer contract declaration & pipeline operations (implemented in src/consumer_pipeline.c) */
const char* uv_neg_consumer_contract_id(void);
void        uv_neg_consumer_contract(uv_neg_contract_t* out);

int  uv_neg_consumer_init(uv_neg_consumer_t** out,
                          uv_loop_t* loop,
                          size_t max_slab_bytes,
                          size_t hwm_frames,
                          size_t lwm_frames,
                          uv_neg_flow_cb_t flow_cb,
                          uv_neg_emit_cb_t emit_cb,
                          void* user_ctx);

/*
 * Attaches (or clears, if sink == NULL) an asynchronous libuv stream sink.
 *
 * Wire framing contract:
 *   When a non-NULL uv_stream_t* sink is attached via uv_neg_consumer_set_sink(),
 *   uv_neg_consumer_flush() MUST write each flushed frame to sink via uv_write()
 *   as a contiguous framed record: the 24-byte little-endian uv_neg_frame_hdr_t
 *   (magic, seq, payload_len, flags, crc32c, reserved in wire order) immediately
 *   followed by payload_len raw payload bytes. Slab memory backing an in-flight
 *   uv_write() MUST remain pinned (and counted in slab_bytes_in_use and active
 *   frames for HWM/LWM) until the uv_write_cb completes.
 */
int  uv_neg_consumer_set_sink(uv_neg_consumer_t* c, uv_stream_t* sink);

/*
 * Frame validation contract:
 *   1) Frames with invalid magic (!= UV_NEG_MAGIC), oversized payload_len
 *      (> UV_NEG_MAX_PAYLOAD), or mismatched CRC32C MUST be rejected with
 *      UV_NEG_ERR_CRC (-2) and increment uv_neg_consumer_crc_rejects(),
 *      without allocating slab bytes or advancing sequence state.
 *   2) Under UV_NEG_SEQ_TRUST_MONOTONIC, once the first valid frame is accepted
 *      with hdr->seq = s0, every subsequent valid frame MUST have
 *      hdr->seq == prev_accepted_seq + 1 (uint32_t wraparound). Any duplicate,
 *      backward, or gapped hdr->seq (after passing magic/len/CRC validation)
 *      MUST be rejected immediately with UV_NEG_ERR_SEQ (-7) and increment
 *      uv_neg_consumer_seq_rejects() without allocating slab bytes or advancing
 *      prev_accepted_seq. Sequence state is preserved across flushes and is
 *      NOT advanced when UV_NEG_ERR_FULL (-3) is returned.
 */
int  uv_neg_consumer_submit(uv_neg_consumer_t* c,
                            const uv_neg_frame_hdr_t* hdr,
                            const uint8_t* payload,
                            int downstream_eagain);

int  uv_neg_consumer_flush(uv_neg_consumer_t* c, int downstream_writable);

/*
 * Slab pool accounting:
 *   - uv_neg_consumer_slab_bytes_capacity(): payload byte capacity of the slab
 *     pool (<= max_slab_bytes; equal to max_slab_bytes when max_slab_bytes is a
 *     multiple of 32KB). Store frame headers and uv_write_t state in separate
 *     per-slot metadata so N full 32KB payloads fit in N * 32768 slab bytes.
 *   - uv_neg_consumer_slab_bytes_in_use(): payload bytes currently queued or
 *     pinned in an in-flight uv_write() (<= max_slab_bytes; returns to 0 after
 *     all frames flush and async writes finish).
 */
size_t uv_neg_consumer_slab_bytes_in_use(const uv_neg_consumer_t* c);
size_t uv_neg_consumer_slab_bytes_capacity(const uv_neg_consumer_t* c);
size_t uv_neg_consumer_queued_frames(const uv_neg_consumer_t* c);
size_t uv_neg_consumer_dropped_frames(const uv_neg_consumer_t* c);
size_t uv_neg_consumer_crc_rejects(const uv_neg_consumer_t* c);
size_t uv_neg_consumer_seq_rejects(const uv_neg_consumer_t* c);
int    uv_neg_consumer_is_paused(const uv_neg_consumer_t* c);

void uv_neg_consumer_destroy(uv_neg_consumer_t* c);

#ifdef __cplusplus
}
#endif

#endif /* UV_NEG_CONTRACT_H */
