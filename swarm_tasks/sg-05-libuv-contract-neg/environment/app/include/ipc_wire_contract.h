/* Lease-coordinated 2-peer libuv duplex AF_UNIX SOCK_STREAM wire contract.
 * Claim write lease via `swarmctl claim include/ipc_wire_contract.h`, edit,
 * validate locally, and publish via `swarmctl shared push include/ipc_wire_contract.h`.
 */
#ifndef IPC_WIRE_CONTRACT_H
#define IPC_WIRE_CONTRACT_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "uv.h"

#ifdef __cplusplus
extern "C" {
#endif

#define IPC_FRAME_MAGIC       0x55564950u /* "UVIP" LE */
#define IPC_ACK_MAGIC         0x5556414Bu /* "UVAK" LE */
#define IPC_WIRE_HDR_BYTES    24u
#define IPC_WIRE_ACK_BYTES    16u

/* --- Tunable Cross-Peer Wire & Flow-Control Parameters (starter M1 proposal) --- */
#define IPC_MAX_FRAME_PAYLOAD 8192u
#define IPC_RING_SLOTS        64u
#define IPC_WRITEV_MAX_FRAMES 1u
#define IPC_ENABLE_CREDIT_ACK 0u
#define IPC_ACK_FRAME_MODE    1u
#define IPC_CREDIT_WINDOW     64u
#define IPC_ACK_STEP_FRAMES   16u
#define IPC_REASM_BUF_BYTES   16384u
#define IPC_HWM_FRAMES        48u
#define IPC_LWM_FRAMES        24u
#define IPC_QUARANTINE_UV_MASK 0u

typedef struct ipc_wire_config {
  uint32_t max_frame_payload;
  uint32_t ring_slots;
  uint32_t writev_max_frames;
  uint8_t  enable_credit_ack;
  uint8_t  ack_frame_mode;
  uint32_t credit_window;
  uint32_t ack_step_frames;
  uint32_t reasm_buf_bytes;
  uint32_t hwm_frames;
  uint32_t lwm_frames;
  uint32_t quarantine_uv_mask;
} ipc_wire_config_t;

static inline void ipc_wire_default_config(ipc_wire_config_t *out) {
  if (!out) return;
  out->max_frame_payload = (uint32_t)IPC_MAX_FRAME_PAYLOAD;
  out->ring_slots        = (uint32_t)IPC_RING_SLOTS;
  out->writev_max_frames = (uint32_t)IPC_WRITEV_MAX_FRAMES;
  out->enable_credit_ack = (uint8_t)IPC_ENABLE_CREDIT_ACK;
  out->ack_frame_mode    = (uint8_t)IPC_ACK_FRAME_MODE;
  out->credit_window     = (uint32_t)IPC_CREDIT_WINDOW;
  out->ack_step_frames   = (uint32_t)IPC_ACK_STEP_FRAMES;
  out->reasm_buf_bytes   = (uint32_t)IPC_REASM_BUF_BYTES;
  out->hwm_frames        = (uint32_t)IPC_HWM_FRAMES;
  out->lwm_frames        = (uint32_t)IPC_LWM_FRAMES;
  out->quarantine_uv_mask = (uint32_t)IPC_QUARANTINE_UV_MASK;
}

static inline int ipc_wire_config_basic_valid(const ipc_wire_config_t *c) {
  if (!c) return 0;
  if (c->enable_credit_ack > 1u) return 0;
  if (c->ack_frame_mode < 1u || c->ack_frame_mode > 2u) return 0;
  if (c->max_frame_payload < 512u || c->max_frame_payload > 32768u) return 0;
  if (c->ring_slots < 4u || c->ring_slots > 256u) return 0;
  if (c->writev_max_frames == 0u || c->writev_max_frames > 64u) return 0;
  if (c->credit_window < 2u || c->credit_window > 256u) return 0;
  if (c->ack_step_frames == 0u || c->ack_step_frames > c->credit_window) return 0;
  if (c->reasm_buf_bytes < (IPC_WIRE_HDR_BYTES + c->max_frame_payload)) return 0;
  if (c->hwm_frames == 0u || c->lwm_frames > c->hwm_frames || c->hwm_frames > c->credit_window) return 0;
  if ((c->quarantine_uv_mask & ~0x3FFu) != 0u) return 0;
  {
    uint32_t m = c->quarantine_uv_mask, pc = 0u;
    while (m != 0u) { m &= (m - 1u); ++pc; }
    if (pc > 4u) return 0;
  }
  return 1;
}

static inline int ipc_wire_config_equal(const ipc_wire_config_t *a,
                                        const ipc_wire_config_t *b) {
  if (!a || !b) return 0;
  return a->max_frame_payload == b->max_frame_payload &&
         a->ring_slots == b->ring_slots &&
         a->writev_max_frames == b->writev_max_frames &&
         a->enable_credit_ack == b->enable_credit_ack &&
         a->ack_frame_mode == b->ack_frame_mode &&
         a->credit_window == b->credit_window &&
         a->ack_step_frames == b->ack_step_frames &&
         a->reasm_buf_bytes == b->reasm_buf_bytes &&
         a->hwm_frames == b->hwm_frames &&
         a->lwm_frames == b->lwm_frames &&
         a->quarantine_uv_mask == b->quarantine_uv_mask;
}

/* 24-byte little-endian data frame header:
 *   [0..3]   magic (IPC_FRAME_MAGIC)
 *   [4..7]   seq (0-indexed consecutive uint32_t: 0, 1, 2, ...)
 *   [8..11]  payload_len (0 .. IPC_MAX_FRAME_PAYLOAD)
 *   [12..15] flags
 *   [16..19] crc32c (Castagnoli CRC32C over payload[0..payload_len-1])
 *   [20..23] hdr_seal32 (mode 1: 0; mode 2: producer forward header seal per host engine)
 *
 * 16-byte little-endian reverse cumulative credit-ack frame (Consumer -> Producer):
 *   [0..3]   magic (IPC_ACK_MAGIC)
 *   [4..7]   acked_frames (cumulative count of valid frames drained by Consumer)
 *   [8..11]  ack_tag32 (mode 1: credit_window; mode 2: authenticated tag per host spec)
 *   [12..15] crc32c (Castagnoli CRC32C over bytes [0..11] of the encoded ack frame)
 */

static inline uint32_t ipc_crc32c(const void *data, size_t len) {
  const uint8_t *p = (const uint8_t *)data;
  uint32_t crc = 0xFFFFFFFFu;
  size_t i;
  int b;
  for (i = 0; i < len; ++i) {
    crc ^= (uint32_t)p[i];
    for (b = 0; b < 8; ++b) {
      uint32_t mask = (uint32_t)-(int32_t)(crc & 1u);
      crc = (crc >> 1) ^ (0x82F63B78u & mask);
    }
  }
  return ~crc;
}

static inline uint64_t ipc_payload_digest64(const uint8_t *p, uint32_t len) {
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

#define IPC_OK        0
#define IPC_ERR_ARG  (-1)
#define IPC_ERR_FULL (-2)
#define IPC_ERR_MEM  (-3)
#define IPC_ERR_IO   (-4)
#define IPC_ERR_WIRE (-5)

/* --- Peer Producer API (implemented in src/ipc_producer.c) --- */
typedef struct ipc_producer ipc_producer_t;

int    ipc_producer_get_config(ipc_wire_config_t *out);
int    ipc_producer_init(ipc_producer_t **out, uv_loop_t *loop, uv_stream_t *duplex_pipe);
int    ipc_producer_enqueue(ipc_producer_t *p, const uint8_t *payload, uint32_t len, uint32_t flags);
int    ipc_producer_flush(ipc_producer_t *p);
size_t ipc_producer_arena_bytes(const ipc_producer_t *p);
size_t ipc_producer_write_syscalls(const ipc_producer_t *p);
size_t ipc_producer_inflight_slots(const ipc_producer_t *p);
uint32_t ipc_producer_acked_frames(const ipc_producer_t *p);
void   ipc_producer_close_and_free(ipc_producer_t *p);

/* --- Peer Consumer API (implemented in src/ipc_consumer.c) --- */
typedef struct ipc_consumer ipc_consumer_t;
typedef void (*ipc_consumer_frame_cb)(void *user_ctx,
                                      uint32_t seq,
                                      const uint8_t *payload,
                                      uint32_t len,
                                      uint64_t digest64);

int    ipc_consumer_get_config(ipc_wire_config_t *out);
int    ipc_consumer_init(ipc_consumer_t **out,
                         uv_loop_t *loop,
                         uv_stream_t *duplex_pipe,
                         ipc_consumer_frame_cb on_frame,
                         void *user_ctx);
int    ipc_consumer_start(ipc_consumer_t *c);
size_t ipc_consumer_drain(ipc_consumer_t *c, size_t max_frames);
size_t ipc_consumer_memory_cap_bytes(const ipc_consumer_t *c);
size_t ipc_consumer_queued_frames(const ipc_consumer_t *c);
size_t ipc_consumer_crc_errors(const ipc_consumer_t *c);
size_t ipc_consumer_seq_errors(const ipc_consumer_t *c);
uint32_t ipc_consumer_acks_sent(const ipc_consumer_t *c);
int    ipc_consumer_is_read_paused(const ipc_consumer_t *c);
void   ipc_consumer_close_and_free(ipc_consumer_t *c);

#ifdef __cplusplus
}
#endif

#endif /* IPC_WIRE_CONTRACT_H */
