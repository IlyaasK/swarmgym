/* Peer Producer: libuv duplex AF_UNIX framed producer (owned exclusively by peer_producer). */
#include "ipc_wire_contract.h"

#include <stdlib.h>
#include <string.h>

typedef struct prod_slot {
  uint8_t    hdr[IPC_WIRE_HDR_BYTES];
  uint8_t   *payload;
  uint32_t   payload_len;
  uint32_t   seq;
  int        queued;
  uv_write_t wreq;
} prod_slot_t;

struct ipc_producer {
  ipc_wire_config_t cfg;
  uv_loop_t        *loop;
  uv_stream_t      *pipe;
  uint8_t          *arena;
  size_t            arena_bytes;
  prod_slot_t      *slots;
  uint32_t          next_seq;
  uint32_t          write_idx;
  uint32_t          flush_idx;
  size_t            queued_cnt;
  size_t            write_calls;
  uint32_t          acked_cnt;
};

static void put_u32le(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xFFu);
  p[1] = (uint8_t)((v >> 8) & 0xFFu);
  p[2] = (uint8_t)((v >> 16) & 0xFFu);
  p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void noop_write_cb(uv_write_t *req, int status) {
  (void)req;
  (void)status;
}

int ipc_producer_get_config(ipc_wire_config_t *out) {
  if (!out) return IPC_ERR_ARG;
  ipc_wire_default_config(out);
  return ipc_wire_config_basic_valid(out) ? IPC_OK : IPC_ERR_ARG;
}

int ipc_producer_init(ipc_producer_t **out, uv_loop_t *loop, uv_stream_t *duplex_pipe) {
  ipc_wire_config_t cfg;
  ipc_producer_t *p;
  size_t slot_stride;
  uint32_t i;

  if (!out || !loop || !duplex_pipe) return IPC_ERR_ARG;
  if (ipc_producer_get_config(&cfg) != IPC_OK) return IPC_ERR_ARG;

  slot_stride = (size_t)IPC_WIRE_HDR_BYTES + (size_t)cfg.max_frame_payload;
  p = (ipc_producer_t *)calloc(1, sizeof(*p));
  if (!p) return IPC_ERR_MEM;
  p->cfg = cfg;
  p->loop = loop;
  p->pipe = duplex_pipe;
  p->arena_bytes = (size_t)cfg.ring_slots * slot_stride;
  p->arena = (uint8_t *)malloc(p->arena_bytes);
  p->slots = (prod_slot_t *)calloc(cfg.ring_slots, sizeof(*p->slots));
  if (!p->arena || !p->slots) {
    free(p->slots);
    free(p->arena);
    free(p);
    return IPC_ERR_MEM;
  }
  for (i = 0; i < cfg.ring_slots; ++i) {
    p->slots[i].payload = p->arena + ((size_t)i * slot_stride) + IPC_WIRE_HDR_BYTES;
  }
  *out = p;
  return IPC_OK;
}

int ipc_producer_enqueue(ipc_producer_t *p, const uint8_t *payload, uint32_t len, uint32_t flags) {
  prod_slot_t *s;
  uint32_t crc;
  if (!p || (len > 0 && !payload) || len > p->cfg.max_frame_payload) return IPC_ERR_ARG;
  if (p->queued_cnt >= p->cfg.ring_slots) return IPC_ERR_FULL;

  s = &p->slots[p->write_idx % p->cfg.ring_slots];
  s->seq = p->next_seq++;
  s->payload_len = len;
  if (len > 0) memcpy(s->payload, payload, len);
  crc = ipc_crc32c(len > 0 ? payload : (const uint8_t *)"", len);
  put_u32le(s->hdr + 0, IPC_FRAME_MAGIC);
  put_u32le(s->hdr + 4, s->seq);
  put_u32le(s->hdr + 8, len);
  put_u32le(s->hdr + 12, flags);
  put_u32le(s->hdr + 16, crc);
  put_u32le(s->hdr + 20, 0u);
  s->queued = 1;
  p->write_idx++;
  p->queued_cnt++;
  return IPC_OK;
}

int ipc_producer_flush(ipc_producer_t *p) {
  if (!p) return IPC_ERR_ARG;
  while (p->queued_cnt > 0) {
    prod_slot_t *s = &p->slots[p->flush_idx % p->cfg.ring_slots];
    uv_buf_t iov[2];
    iov[0] = uv_buf_init((char *)s->hdr, IPC_WIRE_HDR_BYTES);
    iov[1] = uv_buf_init((char *)s->payload, s->payload_len);
    if (uv_write(&s->wreq, p->pipe, iov, s->payload_len > 0 ? 2u : 1u, noop_write_cb) < 0) {
      return IPC_ERR_IO;
    }
    p->write_calls++;
    s->queued = 0;
    p->flush_idx++;
    p->queued_cnt--;
  }
  return IPC_OK;
}

size_t ipc_producer_arena_bytes(const ipc_producer_t *p) { return p ? p->arena_bytes : 0; }
size_t ipc_producer_write_syscalls(const ipc_producer_t *p) { return p ? p->write_calls : 0; }
size_t ipc_producer_inflight_slots(const ipc_producer_t *p) { return p ? p->queued_cnt : 0; }
uint32_t ipc_producer_acked_frames(const ipc_producer_t *p) { return p ? p->acked_cnt : 0; }

void ipc_producer_close_and_free(ipc_producer_t *p) {
  if (!p) return;
  free(p->slots);
  free(p->arena);
  free(p);
}
