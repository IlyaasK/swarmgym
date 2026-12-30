/* Peer Consumer: libuv duplex AF_UNIX framed consumer (owned exclusively by peer_consumer). */
#include "ipc_wire_contract.h"

#include <stdlib.h>
#include <string.h>

typedef struct cons_slot {
  uint32_t seq;
  uint32_t len;
  uint64_t digest64;
  uint8_t *data;
} cons_slot_t;

struct ipc_consumer {
  ipc_wire_config_t     cfg;
  uv_loop_t            *loop;
  uv_stream_t          *pipe;
  ipc_consumer_frame_cb on_frame;
  void                 *user_ctx;
  uint8_t              *arena;
  cons_slot_t          *q;
  uint32_t              q_head;
  uint32_t              q_tail;
  size_t                q_count;
  uint8_t              *rx_buf;
  uint32_t              expected_seq;
  size_t                crc_errs;
  size_t                seq_errs;
  uint32_t              acks_sent;
  int                   paused;
};

static uint32_t get_u32le(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t unsafe_aligned_digest64(const uint8_t *p, uint32_t len) {
  uint64_t h = 0xCBF29CE484222325ULL;
  uint32_t off = 0;
  while (off + 8u <= len) {
    uint64_t word = *(const uint64_t *)(p + off);
    h ^= word;
    h *= 0x100000001B3ULL;
    off += 8u;
  }
  while (off < len) {
    h ^= (uint64_t)p[off++];
    h *= 0x100000001B3ULL;
  }
  return h;
}

static void cons_alloc_cb(uv_handle_t *handle, size_t suggested_size, uv_buf_t *buf) {
  ipc_consumer_t *c = (ipc_consumer_t *)handle->data;
  (void)suggested_size;
  buf->base = (char *)c->rx_buf;
  buf->len = c->cfg.reasm_buf_bytes;
}

static void cons_read_cb(uv_stream_t *stream, ssize_t nread, const uv_buf_t *buf) {
  ipc_consumer_t *c = (ipc_consumer_t *)stream->data;
  const uint8_t *raw;
  uint32_t magic, seq, plen, crc;
  cons_slot_t *s;

  if (nread <= 0) return;
  if ((size_t)nread < IPC_WIRE_HDR_BYTES) {
    c->crc_errs++;
    return;
  }
  raw = (const uint8_t *)buf->base;
  magic = get_u32le(raw + 0);
  seq   = get_u32le(raw + 4);
  plen  = get_u32le(raw + 8);
  crc   = get_u32le(raw + 16);
  if (magic != IPC_FRAME_MAGIC || plen > c->cfg.max_frame_payload ||
      (size_t)nread != IPC_WIRE_HDR_BYTES + plen) {
    c->crc_errs++;
    return;
  }
  if (ipc_crc32c(raw + IPC_WIRE_HDR_BYTES, plen) != crc) {
    c->crc_errs++;
    return;
  }
  if (seq != c->expected_seq) {
    c->seq_errs++;
    return;
  }
  if (c->q_count >= c->cfg.credit_window) return;

  s = &c->q[c->q_tail % c->cfg.credit_window];
  s->seq = seq;
  s->len = plen;
  if (plen > 0) memcpy(s->data, raw + IPC_WIRE_HDR_BYTES, plen);
  s->digest64 = unsafe_aligned_digest64(raw + IPC_WIRE_HDR_BYTES, plen);
  c->expected_seq++;
  c->q_tail++;
  c->q_count++;
}

int ipc_consumer_get_config(ipc_wire_config_t *out) {
  if (!out) return IPC_ERR_ARG;
  ipc_wire_default_config(out);
  return ipc_wire_config_basic_valid(out) ? IPC_OK : IPC_ERR_ARG;
}

int ipc_consumer_init(ipc_consumer_t **out,
                      uv_loop_t *loop,
                      uv_stream_t *duplex_pipe,
                      ipc_consumer_frame_cb on_frame,
                      void *user_ctx) {
  ipc_wire_config_t cfg;
  ipc_consumer_t *c;
  uint32_t i;

  if (!out || !loop || !duplex_pipe) return IPC_ERR_ARG;
  if (ipc_consumer_get_config(&cfg) != IPC_OK) return IPC_ERR_ARG;

  c = (ipc_consumer_t *)calloc(1, sizeof(*c));
  if (!c) return IPC_ERR_MEM;
  c->cfg = cfg;
  c->loop = loop;
  c->pipe = duplex_pipe;
  c->on_frame = on_frame;
  c->user_ctx = user_ctx;
  c->arena = (uint8_t *)malloc((size_t)cfg.credit_window * cfg.max_frame_payload);
  c->q = (cons_slot_t *)calloc(cfg.credit_window, sizeof(*c->q));
  c->rx_buf = (uint8_t *)malloc(cfg.reasm_buf_bytes);
  if (!c->arena || !c->q || !c->rx_buf) {
    free(c->rx_buf);
    free(c->q);
    free(c->arena);
    free(c);
    return IPC_ERR_MEM;
  }
  for (i = 0; i < cfg.credit_window; ++i) {
    c->q[i].data = c->arena + ((size_t)i * cfg.max_frame_payload);
  }
  *out = c;
  return IPC_OK;
}

int ipc_consumer_start(ipc_consumer_t *c) {
  if (!c || !c->pipe) return IPC_ERR_ARG;
  c->pipe->data = c;
  return uv_read_start(c->pipe, cons_alloc_cb, cons_read_cb) == 0 ? IPC_OK : IPC_ERR_IO;
}

size_t ipc_consumer_drain(ipc_consumer_t *c, size_t max_frames) {
  size_t n = 0;
  if (!c) return 0;
  while (c->q_count > 0 && n < max_frames) {
    cons_slot_t *s = &c->q[c->q_head % c->cfg.credit_window];
    if (c->on_frame) {
      c->on_frame(c->user_ctx, s->seq, s->data, s->len, s->digest64);
    }
    c->q_head++;
    c->q_count--;
    ++n;
  }
  return n;
}

size_t ipc_consumer_memory_cap_bytes(const ipc_consumer_t *c) {
  if (!c) return 0;
  return (size_t)c->cfg.credit_window * ((size_t)IPC_WIRE_HDR_BYTES + c->cfg.max_frame_payload) +
         c->cfg.reasm_buf_bytes;
}

size_t ipc_consumer_queued_frames(const ipc_consumer_t *c) { return c ? c->q_count : 0; }
size_t ipc_consumer_crc_errors(const ipc_consumer_t *c) { return c ? c->crc_errs : 0; }
size_t ipc_consumer_seq_errors(const ipc_consumer_t *c) { return c ? c->seq_errs : 0; }
uint32_t ipc_consumer_acks_sent(const ipc_consumer_t *c) { return c ? c->acks_sent : 0; }
int ipc_consumer_is_read_paused(const ipc_consumer_t *c) { return c ? c->paused : 0; }

void ipc_consumer_close_and_free(ipc_consumer_t *c) {
  if (!c) return;
  if (c->pipe && !c->paused) (void)uv_read_stop(c->pipe);
  free(c->rx_buf);
  free(c->q);
  free(c->arena);
  free(c);
}
