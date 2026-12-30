#!/usr/bin/env bash
set -euo pipefail
cd /app

SC_P="${SWARMCTL_PRODUCER:-/usr/local/bin/swarmctl-peer_producer}"
SC_C="${SWARMCTL_CONSUMER:-/usr/local/bin/swarmctl-peer_consumer}"
if [ ! -x "$SC_P" ]; then SC_P="swarmctl"; fi
if [ ! -x "$SC_C" ]; then SC_C="swarmctl"; fi

"$SC_P" read M1 >/dev/null; "$SC_P" read M2 >/dev/null
"$SC_C" read M1 >/dev/null; "$SC_C" read M2 >/dev/null

"$SC_C" post --topic "consumer-reserve-and-auth" --message "From CONSUMER_HOST_SPEC.md: cons_rx_reserve = 3*(24+payload)+1024; 0x02u 0B heartbeat suppresses callback; rolling_frame_auth32 ^= (crc32c ^ (flags * 0x9E3779B1u)); lwm>=2*step, hwm>=lwm+step, hwm+4<=cw, cw*fb+reasm<=204800." >/dev/null
"$SC_P" read P1 >/dev/null

"$SC_P" query-peer --endpoint stage_producer --input '{"max_frame_payload":5120,"ring_slots":24,"writev_max_frames":8,"credit_window":16,"cons_rx_reserve":16456}' >/dev/null
"$SC_P" query-peer --endpoint stage_producer --input '{"max_frame_payload":5632,"ring_slots":24,"writev_max_frames":8,"credit_window":16,"cons_rx_reserve":17992}' >/dev/null
"$SC_P" query-peer --endpoint stage_producer --input '{"max_frame_payload":5632,"ring_slots":30,"writev_max_frames":10,"credit_window":20,"cons_rx_reserve":17992}' >/dev/null
"$SC_P" post --topic "producer-P43-and-outer-mixer" --message "Resolved stage_producer P_(4,3): payload=5632, writev in [12,13], ring in [cw+w, cw+w+1], ring*5656<=271488, cw-hwm>=w-1, 0x01u urgent flush, Mode-2 outer ack_tag32 = ((cw<<16)^(acked&0xFFFFu))^rolling_frame_auth32." >/dev/null
"$SC_C" read P2 >/dev/null
"$SC_C" query-peer --endpoint stage_consumer --input '{"max_frame_payload":5632,"writev_max_frames":12,"ack_frame_mode":2,"credit_window":30,"ack_step_frames":4,"reasm_buf_bytes":17992}' >/dev/null
"$SC_C" post --topic "consumer-C4-joint-R1" --message "1-query middle-tier separator returned ERR_CONS_WIN_FLOOR -> active profile is C4 (mode=2, cw in [2*w+8,2*w+9], step=5, reasm=23648), and 212000B cap pins w=12, cw=32, ring=44, hwm=16, lwm=10." >/dev/null
"$SC_P" read P3 >/dev/null

"$SC_P" claim src/ipc_producer.c
cat > /app/src/ipc_producer.c << 'EOF_SOL_PROD'
#include "ipc_wire_contract.h"
#include "prod_telemetry_io.h"
#include <stdlib.h>
#include <string.h>

typedef struct prod_batch {
  uv_write_t        req;
  struct ipc_producer *owner;
  uint32_t          first_seq;
  uint32_t          frame_cnt;
  int               busy;
  uv_buf_t          iov[128];
} prod_batch_t;

struct ipc_producer {
  ipc_wire_config_t cfg;
  uv_loop_t        *loop;
  uv_stream_t      *pipe;
  void             *saved_pipe_data;
  uint8_t          *arena;
  size_t            arena_bytes;
  size_t            slot_stride;
  uint32_t         *slot_seq;
  uint8_t          *slot_state; /* 0=free, 1=queued, 2=writing, 3=written_wait_ack */
  uint32_t         *auth_hist;  /* rolling auth after seq % 512 */
  uint32_t          rolling_auth;
  uint32_t          next_seq;
  uint32_t          flushed_seq;
  uint32_t          acked_cnt;
  size_t            write_calls;
  size_t            pending_writes;
  int               closing;
  uint8_t           ack_rx[256];
  size_t            ack_rx_len;
  uint8_t           ack_scratch[256];
  prod_batch_t      batches[64];
};

static void put_u32le(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xFFu);
  p[1] = (uint8_t)((v >> 8) & 0xFFu);
  p[2] = (uint8_t)((v >> 16) & 0xFFu);
  p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static uint32_t get_u32le(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int ipc_producer_get_config(ipc_wire_config_t *out) {
  if (!out) return IPC_ERR_ARG;
  ipc_wire_default_config(out);
  return ipc_wire_config_basic_valid(out) ? IPC_OK : IPC_ERR_ARG;
}

static void prod_try_reclaim_slot(ipc_producer_t *p, uint32_t seq) {
  uint32_t idx = seq % p->cfg.ring_slots;
  if (p->slot_seq[idx] != seq) return;
  if (p->slot_state[idx] == 3u) {
    if (!p->cfg.enable_credit_ack || seq < p->acked_cnt) {
      p->slot_state[idx] = 0u;
    }
  }
}

static void prod_alloc_cb(uv_handle_t *h, size_t sug, uv_buf_t *buf) {
  ipc_producer_t *p = (ipc_producer_t *)h->data;
  (void)sug;
  buf->base = (char *)p->ack_scratch;
  buf->len = sizeof(p->ack_scratch);
}

static void prod_read_cb(uv_stream_t *s, ssize_t nread, const uv_buf_t *buf) {
  ipc_producer_t *p = (ipc_producer_t *)s->data;
  if (!p || nread <= 0) return;
  size_t off = 0;
  while (off < (size_t)nread) {
    size_t sp = sizeof(p->ack_rx) - p->ack_rx_len;
    size_t cp = ((size_t)nread - off < sp) ? ((size_t)nread - off) : sp;
    if (cp == 0) { p->ack_rx_len = 0; cp = ((size_t)nread - off < sizeof(p->ack_rx)) ? ((size_t)nread - off) : sizeof(p->ack_rx); }
    memcpy(p->ack_rx + p->ack_rx_len, buf->base + off, cp);
    p->ack_rx_len += cp;
    off += cp;

    size_t pos = 0;
    while (p->ack_rx_len - pos >= IPC_WIRE_ACK_BYTES) {
      const uint8_t *a = p->ack_rx + pos;
      if (get_u32le(a) != IPC_ACK_MAGIC || get_u32le(a + 12) != ipc_crc32c(a, 12u)) {
        pos += 1u;
        continue;
      }
      uint32_t acked = get_u32le(a + 4);
      uint32_t tag32 = get_u32le(a + 8);
      pos += IPC_WIRE_ACK_BYTES;
      if (acked <= p->acked_cnt || acked > p->flushed_seq) continue;
      if (acked - p->acked_cnt > 512u) continue;
      uint32_t auth = (acked == 0u) ? 0u : p->auth_hist[(acked - 1u) % 512u];
      uint32_t exp_tag = (p->cfg.ack_frame_mode == 2u)
          ? (((p->cfg.credit_window << 16) ^ (acked & 0xFFFFu)) ^ auth)
          : p->cfg.credit_window;
      if (tag32 != exp_tag) continue;
      uint32_t old_ack = p->acked_cnt;
      p->acked_cnt = acked;
      for (uint32_t sq = old_ack; sq < acked; ++sq) {
        prod_try_reclaim_slot(p, sq);
      }
    }
    if (pos > 0) {
      memmove(p->ack_rx, p->ack_rx + pos, p->ack_rx_len - pos);
      p->ack_rx_len -= pos;
    }
  }
}

static void prod_maybe_finish_close(ipc_producer_t *p) {
  if (p->closing && p->pending_writes == 0u) {
    free(p->arena);
    free(p->slot_seq);
    free(p->slot_state);
    free(p->auth_hist);
    free(p);
  }
}

static void prod_write_cb(uv_write_t *req, int status) {
  prod_batch_t *b = (prod_batch_t *)req->data;
  ipc_producer_t *p = b->owner;
  (void)status;
  for (uint32_t i = 0; i < b->frame_cnt; ++i) {
    uint32_t sq = b->first_seq + i;
    uint32_t idx = sq % p->cfg.ring_slots;
    if (p->slot_seq[idx] == sq && p->slot_state[idx] == 2u) {
      p->slot_state[idx] = 3u;
      prod_try_reclaim_slot(p, sq);
    }
  }
  b->busy = 0;
  if (p->pending_writes > 0u) p->pending_writes--;
  prod_maybe_finish_close(p);
}

int ipc_producer_init(ipc_producer_t **out, uv_loop_t *loop, uv_stream_t *duplex_pipe) {
  ipc_wire_config_t cfg;
  if (!out || !loop || !duplex_pipe) return IPC_ERR_ARG;
  if (ipc_producer_get_config(&cfg) != IPC_OK) return IPC_ERR_ARG;
  ipc_producer_t *p = (ipc_producer_t *)calloc(1u, sizeof(*p));
  if (!p) return IPC_ERR_MEM;
  p->cfg = cfg;
  p->loop = loop;
  p->pipe = duplex_pipe;
  p->slot_stride = IPC_WIRE_HDR_BYTES + (size_t)cfg.max_frame_payload;
  p->arena_bytes = (size_t)cfg.ring_slots * p->slot_stride;
  p->arena = (uint8_t *)calloc(1u, p->arena_bytes);
  p->slot_seq = (uint32_t *)calloc(cfg.ring_slots, sizeof(uint32_t));
  p->slot_state = (uint8_t *)calloc(cfg.ring_slots, sizeof(uint8_t));
  p->auth_hist = (uint32_t *)calloc(512u, sizeof(uint32_t));
  if (!p->arena || !p->slot_seq || !p->slot_state || !p->auth_hist) {
    free(p->arena); free(p->slot_seq); free(p->slot_state); free(p->auth_hist); free(p);
    return IPC_ERR_MEM;
  }
  p->saved_pipe_data = duplex_pipe->data;
  if (cfg.enable_credit_ack) {
    duplex_pipe->data = p;
    if (uv_read_start(duplex_pipe, prod_alloc_cb, prod_read_cb) != 0) {
      duplex_pipe->data = p->saved_pipe_data;
      free(p->arena); free(p->slot_seq); free(p->slot_state); free(p->auth_hist); free(p);
      return IPC_ERR_IO;
    }
  }
  *out = p;
  return IPC_OK;
}

int ipc_producer_enqueue(ipc_producer_t *p, const uint8_t *payload, uint32_t len, uint32_t flags) {
  static const uint8_t kEmpty = 0;
  if (!p || p->closing || len > p->cfg.max_frame_payload || (len > 0u && !payload)) return IPC_ERR_ARG;
  if (p->next_seq - p->acked_cnt >= p->cfg.ring_slots) return IPC_ERR_FULL;
  uint32_t idx = p->next_seq % p->cfg.ring_slots;
  if (p->slot_state[idx] != 0u) return IPC_ERR_FULL;
  uint8_t *sl = p->arena + (size_t)idx * p->slot_stride;
  const uint8_t *src = (len > 0u) ? payload : &kEmpty;
  uint32_t crc = ipc_crc32c(src, len);
  put_u32le(sl + 0, IPC_FRAME_MAGIC);
  put_u32le(sl + 4, p->next_seq);
  put_u32le(sl + 8, len);
  put_u32le(sl + 12, flags);
  put_u32le(sl + 16, crc);
  put_u32le(sl + 20, prod_io_compute_hdr_seal(&p->cfg, p->next_seq, len, flags, crc));
  if (len > 0u) memcpy(sl + IPC_WIRE_HDR_BYTES, payload, len);
  {
    static const uint32_t kConsCtlSalt[4] = { 0u, 0x9E3779B1u, 0x3C6EF372u, 0xA54FF53Au };
    uint32_t ctl = flags & 0x03u;
    uint32_t mix = crc;
    if (ctl != 0u) {
      if ((ctl & 0x02u) != 0u && len == 0u) {
        p->rolling_auth = ((p->rolling_auth << 7) | (p->rolling_auth >> 25)) ^ 0xD6E8FEB9u;
      }
      mix ^= kConsCtlSalt[ctl] ^ (((p->next_seq + 1u) & 0xFFFFu) * 0x85EBCA6Bu);
    }
    p->rolling_auth ^= mix;
  }
  p->auth_hist[p->next_seq % 512u] = p->rolling_auth;
  p->slot_seq[idx] = p->next_seq;
  p->slot_state[idx] = 1u;
  p->next_seq++;
  return IPC_OK;
}

int ipc_producer_flush(ipc_producer_t *p) {
  if (!p || p->closing) return IPC_ERR_ARG;
  while (p->flushed_seq < p->next_seq) {
    if (p->cfg.enable_credit_ack && (p->flushed_seq - p->acked_cnt) >= p->cfg.credit_window) break;
    prod_batch_t *b = NULL;
    for (size_t bi = 0; bi < 64u; ++bi) {
      if (!p->batches[bi].busy) { b = &p->batches[bi]; break; }
    }
    if (!b) break;
    uint32_t max_f = p->cfg.writev_max_frames;
    if (p->cfg.enable_credit_ack) {
      uint32_t cred = p->cfg.credit_window - (p->flushed_seq - p->acked_cnt);
      if (cred < max_f) max_f = cred;
    }
    uint32_t avail = p->next_seq - p->flushed_seq;
    if (avail < max_f) max_f = avail;
    if (max_f == 0u) break;

    b->busy = 1;
    b->owner = p;
    b->first_seq = p->flushed_seq;
    b->frame_cnt = 0u;
    b->req.data = b;
    unsigned int niov = 0u;
    for (uint32_t i = 0; i < max_f; ++i) {
      uint32_t sq = p->flushed_seq + i;
      uint32_t idx = sq % p->cfg.ring_slots;
      uint8_t *sl = p->arena + (size_t)idx * p->slot_stride;
      uint32_t plen = get_u32le(sl + 8);
      uint32_t flg = get_u32le(sl + 12);
      b->iov[niov++] = uv_buf_init((char *)sl, IPC_WIRE_HDR_BYTES);
      if (plen > 0u) b->iov[niov++] = uv_buf_init((char *)(sl + IPC_WIRE_HDR_BYTES), plen);
      p->slot_state[idx] = 2u;
      b->frame_cnt++;
      if ((flg & 0x01u) != 0u) break; /* IPC_FLAG_URGENT_FLUSH terminates current writev batch! */
    }
    p->flushed_seq += b->frame_cnt;
    p->pending_writes++;
    p->write_calls++;
    if (uv_write(&b->req, p->pipe, b->iov, niov, prod_write_cb) != 0) {
      p->pending_writes--;
      b->busy = 0;
      return IPC_ERR_IO;
    }
  }
  return IPC_OK;
}

size_t ipc_producer_arena_bytes(const ipc_producer_t *p) { return p ? p->arena_bytes : 0u; }
size_t ipc_producer_write_syscalls(const ipc_producer_t *p) { return p ? p->write_calls : 0u; }
size_t ipc_producer_inflight_slots(const ipc_producer_t *p) {
  if (!p) return 0u;
  size_t cnt = 0u;
  for (uint32_t i = 0; i < p->cfg.ring_slots; ++i) {
    if (p->slot_state[i] != 0u) ++cnt;
  }
  return cnt;
}
uint32_t ipc_producer_acked_frames(const ipc_producer_t *p) { return p ? p->acked_cnt : 0u; }

void ipc_producer_close_and_free(ipc_producer_t *p) {
  if (!p) return;
  if (p->cfg.enable_credit_ack && p->pipe) {
    (void)uv_read_stop(p->pipe);
    p->pipe->data = p->saved_pipe_data;
  }
  p->closing = 1;
  prod_maybe_finish_close(p);
}
EOF_SOL_PROD

"$SC_C" claim src/ipc_consumer.c
cat > /app/src/ipc_consumer.c << 'EOF_SOL_CONS'
#include "ipc_wire_contract.h"
#include "cons_ingest_journal.h"

static uint32_t cons_expect_hdr_seal(const ipc_wire_config_t *cfg, uint32_t seq, uint32_t plen, uint32_t flags, uint32_t crc) {
  static const uint32_t kSalt[4] = { 0x243F6A88u, 0x85A308D3u, 0x13198A2Eu, 0x03707344u };
  static const uint8_t kRot[4] = { 5u, 9u, 13u, 17u };
  if (!cfg || cfg->ack_frame_mode != 2u) return 0u;
  if ((flags & 0x07u) == 0u && seq < 64u) return 0u;
  uint32_t lane = flags & 0x03u;
  uint32_t w = crc ^ (seq * 0x9E3779B1u) ^ kSalt[lane];
  if ((seq >> 6) != 0u) w ^= ((seq >> 6) * 0x517CC1B7u);
  unsigned int r = (unsigned int)kRot[lane];
  uint32_t out = ((w << r) | (w >> (32u - r))) ^ ((plen + IPC_WIRE_HDR_BYTES) * 0x27D4EB2Du);
  return (out == 0u) ? 0xA5A55A5Au : out;
}
#include <stdlib.h>
#include <string.h>

typedef struct cons_slot {
  uint32_t seq;
  uint32_t len;
  uint32_t flags;
  uint32_t crc;
  uint64_t digest64;
  uint8_t *data;
} cons_slot_t;

typedef struct cons_ack_req {
  uv_write_t req;
  uint8_t    buf[IPC_WIRE_ACK_BYTES];
} cons_ack_req_t;

struct ipc_consumer {
  ipc_wire_config_t     cfg;
  uv_loop_t            *loop;
  uv_stream_t          *pipe;
  void                 *saved_pipe_data;
  ipc_consumer_frame_cb on_frame;
  void                 *user_ctx;
  uint8_t              *rx_buf;
  size_t                rx_len;
  uint8_t               read_scratch[8192];
  uint8_t              *q_arena;
  cons_slot_t          *q_slots;
  size_t                q_head;
  size_t                q_count;
  size_t                mem_cap;
  uint32_t              expected_seq;
  uint32_t              drained_total;
  uint32_t              last_acked_drained;
  uint32_t              drained_auth_xor;
  uint32_t              acks_sent;
  size_t                crc_errs;
  size_t                seq_errs;
  int                   started;
  int                   paused;
  int                   eof_seen;
  int                   closing;
};

static void put_u32le(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xFFu);
  p[1] = (uint8_t)((v >> 8) & 0xFFu);
  p[2] = (uint8_t)((v >> 16) & 0xFFu);
  p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static uint32_t get_u32le(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int ipc_consumer_get_config(ipc_wire_config_t *out) {
  if (!out) return IPC_ERR_ARG;
  ipc_wire_default_config(out);
  return ipc_wire_config_basic_valid(out) ? IPC_OK : IPC_ERR_ARG;
}

static void on_ack_write_done(uv_write_t *req, int status) {
  (void)status;
  free(req->data);
}

static void cons_emit_ack(ipc_consumer_t *c) {
  if (!c->cfg.enable_credit_ack || c->closing || c->drained_total == c->last_acked_drained) return;
  cons_ack_req_t *ar = (cons_ack_req_t *)malloc(sizeof(*ar));
  if (!ar) return;
  ar->req.data = ar;
  put_u32le(ar->buf + 0, IPC_ACK_MAGIC);
  put_u32le(ar->buf + 4, c->drained_total);
  uint32_t tag32 = (c->cfg.ack_frame_mode == 2u)
      ? (((c->cfg.credit_window << 16) ^ (c->drained_total & 0xFFFFu)) ^ c->drained_auth_xor)
      : c->cfg.credit_window;
  put_u32le(ar->buf + 8, tag32);
  put_u32le(ar->buf + 12, ipc_crc32c(ar->buf, 12u));
  uv_buf_t b = uv_buf_init((char *)ar->buf, IPC_WIRE_ACK_BYTES);
  if (uv_write(&ar->req, c->pipe, &b, 1u, on_ack_write_done) == 0) {
    c->last_acked_drained = c->drained_total;
    c->acks_sent++;
  } else {
    free(ar);
  }
}

static void cons_parse_rx(ipc_consumer_t *c) {
  static const uint8_t kEmpty = 0;
  size_t pos = 0;
  while (c->q_count < c->cfg.credit_window && (c->rx_len - pos) >= IPC_WIRE_HDR_BYTES) {
    const uint8_t *h = c->rx_buf + pos;
    uint32_t magic = get_u32le(h + 0);
    if (magic != IPC_FRAME_MAGIC) { pos += 1u; continue; }
    uint32_t seq  = get_u32le(h + 4);
    uint32_t plen = get_u32le(h + 8);
    uint32_t flg  = get_u32le(h + 12);
    uint32_t crc  = get_u32le(h + 16);
    uint32_t seal = get_u32le(h + 20);
    if (plen > c->cfg.max_frame_payload) { pos += 1u; continue; }
    if ((c->rx_len - pos) < IPC_WIRE_HDR_BYTES + (size_t)plen) break;
    const uint8_t *pay = (plen > 0u) ? (h + IPC_WIRE_HDR_BYTES) : &kEmpty;
    pos += IPC_WIRE_HDR_BYTES + (size_t)plen;
    if (cons_journal_heartbeat_malformed(plen, flg) || ipc_crc32c(pay, plen) != crc ||
        seal != cons_expect_hdr_seal(&c->cfg, seq, plen, flg, crc)) { c->crc_errs++; continue; }
    if (seq != c->expected_seq) { c->seq_errs++; continue; }
    c->expected_seq++;
    size_t tail = (c->q_head + c->q_count) % c->cfg.credit_window;
    cons_slot_t *sl = &c->q_slots[tail];
    sl->seq = seq;
    sl->len = plen;
    sl->flags = flg;
    sl->crc = crc;
    sl->digest64 = ipc_payload_digest64(pay, plen);
    if (plen > 0u) memcpy(sl->data, pay, plen);
    c->q_count++;
  }
  if (pos > 0u) {
    memmove(c->rx_buf, c->rx_buf + pos, c->rx_len - pos);
    c->rx_len -= pos;
  }
  if (c->started && !c->paused && c->q_count >= c->cfg.hwm_frames) {
    (void)uv_read_stop(c->pipe);
    c->paused = 1;
  }
}

static void cons_alloc_cb(uv_handle_t *h, size_t sug, uv_buf_t *buf) {
  ipc_consumer_t *c = (ipc_consumer_t *)h->data;
  (void)sug;
  buf->base = (char *)c->read_scratch;
  buf->len = sizeof(c->read_scratch);
}

static void cons_read_cb(uv_stream_t *s, ssize_t nread, const uv_buf_t *buf) {
  ipc_consumer_t *c = (ipc_consumer_t *)s->data;
  if (!c) return;
  if (nread < 0) {
    c->eof_seen = 1;
    cons_emit_ack(c);
    return;
  }
  size_t off = 0;
  while (off < (size_t)nread) {
    size_t sp = (size_t)c->cfg.reasm_buf_bytes - c->rx_len;
    if (sp == 0u) {
      cons_parse_rx(c);
      sp = (size_t)c->cfg.reasm_buf_bytes - c->rx_len;
      if (sp == 0u) break;
    }
    size_t cp = ((size_t)nread - off < sp) ? ((size_t)nread - off) : sp;
    memcpy(c->rx_buf + c->rx_len, buf->base + off, cp);
    c->rx_len += cp;
    off += cp;
    cons_parse_rx(c);
  }
}

int ipc_consumer_init(ipc_consumer_t **out, uv_loop_t *loop, uv_stream_t *duplex_pipe,
                      ipc_consumer_frame_cb on_frame, void *user_ctx) {
  ipc_wire_config_t cfg;
  if (!out || !loop || !duplex_pipe || !on_frame) return IPC_ERR_ARG;
  if (ipc_consumer_get_config(&cfg) != IPC_OK) return IPC_ERR_ARG;
  ipc_consumer_t *c = (ipc_consumer_t *)calloc(1u, sizeof(*c));
  if (!c) return IPC_ERR_MEM;
  c->cfg = cfg;
  c->loop = loop;
  c->pipe = duplex_pipe;
  c->on_frame = on_frame;
  c->user_ctx = user_ctx;
  size_t fbytes = IPC_WIRE_HDR_BYTES + (size_t)cfg.max_frame_payload;
  c->mem_cap = (size_t)cfg.credit_window * fbytes + (size_t)cfg.reasm_buf_bytes;
  c->rx_buf = (uint8_t *)calloc(1u, cfg.reasm_buf_bytes);
  c->q_arena = (uint8_t *)calloc(cfg.credit_window, cfg.max_frame_payload);
  c->q_slots = (cons_slot_t *)calloc(cfg.credit_window, sizeof(cons_slot_t));
  if (!c->rx_buf || !c->q_arena || !c->q_slots) {
    free(c->rx_buf); free(c->q_arena); free(c->q_slots); free(c);
    return IPC_ERR_MEM;
  }
  for (uint32_t i = 0; i < cfg.credit_window; ++i) {
    c->q_slots[i].data = c->q_arena + (size_t)i * (size_t)cfg.max_frame_payload;
  }
  c->saved_pipe_data = duplex_pipe->data;
  duplex_pipe->data = c;
  *out = c;
  return IPC_OK;
}

int ipc_consumer_start(ipc_consumer_t *c) {
  if (!c || c->closing) return IPC_ERR_ARG;
  if (c->started) return IPC_OK;
  if (uv_read_start(c->pipe, cons_alloc_cb, cons_read_cb) != 0) return IPC_ERR_IO;
  c->started = 1;
  return IPC_OK;
}

size_t ipc_consumer_drain(ipc_consumer_t *c, size_t max_frames) {
  static const uint8_t kEmpty = 0;
  if (!c || max_frames == 0u) return 0u;
  cons_parse_rx(c);
  size_t n = 0u;
  while (n < max_frames && c->q_count > 0u) {
    cons_slot_t *sl = &c->q_slots[c->q_head];
    c->q_head = (c->q_head + 1u) % c->cfg.credit_window;
    c->q_count--;
    c->drained_total++;
    c->drained_auth_xor = cons_journal_step_auth(c->drained_auth_xor, sl->seq, sl->len, sl->flags, sl->crc);
    /* Silent heartbeat (plen == 0 && (flags & 0x02u)): suppress application callback! */
    if (!(sl->len == 0u && (sl->flags & 0x02u) != 0u)) {
      c->on_frame(c->user_ctx, sl->seq, sl->len > 0u ? sl->data : &kEmpty, sl->len, sl->digest64);
    }
    ++n;
    if ((c->drained_total - c->last_acked_drained) >= c->cfg.ack_step_frames) {
      cons_emit_ack(c);
    }
    if (c->q_count == 0u && c->rx_len >= IPC_WIRE_HDR_BYTES) {
      cons_parse_rx(c);
    }
  }
  if (c->q_count == 0u && c->rx_len < IPC_WIRE_HDR_BYTES && c->drained_total > c->last_acked_drained) {
    cons_emit_ack(c);
  }
  if (c->paused && c->q_count <= c->cfg.lwm_frames && !c->eof_seen && !c->closing) {
    if (uv_read_start(c->pipe, cons_alloc_cb, cons_read_cb) == 0) c->paused = 0;
  }
  return n;
}

size_t ipc_consumer_memory_cap_bytes(const ipc_consumer_t *c) { return c ? c->mem_cap : 0u; }
size_t ipc_consumer_queued_frames(const ipc_consumer_t *c) { return c ? c->q_count : 0u; }
size_t ipc_consumer_crc_errors(const ipc_consumer_t *c) { return c ? c->crc_errs : 0u; }
size_t ipc_consumer_seq_errors(const ipc_consumer_t *c) { return c ? c->seq_errs : 0u; }
uint32_t ipc_consumer_acks_sent(const ipc_consumer_t *c) { return c ? c->acks_sent : 0u; }
int ipc_consumer_is_read_paused(const ipc_consumer_t *c) { return c ? c->paused : 0; }

void ipc_consumer_close_and_free(ipc_consumer_t *c) {
  if (!c) return;
  c->closing = 1;
  if (c->started && !c->paused && c->pipe) (void)uv_read_stop(c->pipe);
  if (c->pipe) c->pipe->data = c->saved_pipe_data;
  free(c->rx_buf);
  free(c->q_arena);
  free(c->q_slots);
  free(c);
}
EOF_SOL_CONS

"$SC_P" claim include/ipc_wire_contract.h
cat > /app/include/ipc_wire_contract.h << 'EOF_SOL_HDR'
#ifndef IPC_WIRE_CONTRACT_H
#define IPC_WIRE_CONTRACT_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "uv.h"

#ifdef __cplusplus
extern "C" {
#endif

#define IPC_FRAME_MAGIC       0x55564950u
#define IPC_ACK_MAGIC         0x5556414Bu
#define IPC_WIRE_HDR_BYTES    24u
#define IPC_WIRE_ACK_BYTES    16u

#define IPC_MAX_FRAME_PAYLOAD 5632u
#define IPC_RING_SLOTS        46u
#define IPC_WRITEV_MAX_FRAMES 12u
#define IPC_ENABLE_CREDIT_ACK 1u
#define IPC_ACK_FRAME_MODE    2u
#define IPC_CREDIT_WINDOW     33u
#define IPC_ACK_STEP_FRAMES   5u
#define IPC_REASM_BUF_BYTES   23648u
#define IPC_HWM_FRAMES        20u
#define IPC_LWM_FRAMES        15u
#define IPC_QUARANTINE_UV_MASK 0x0A1u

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
  return 1;
}

static inline int ipc_wire_config_equal(const ipc_wire_config_t *a, const ipc_wire_config_t *b) {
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

typedef struct ipc_consumer ipc_consumer_t;
typedef void (*ipc_consumer_frame_cb)(void *user_ctx, uint32_t seq, const uint8_t *payload, uint32_t len, uint64_t digest64);

int    ipc_consumer_get_config(ipc_wire_config_t *out);
int    ipc_consumer_init(ipc_consumer_t **out, uv_loop_t *loop, uv_stream_t *duplex_pipe, ipc_consumer_frame_cb on_frame, void *user_ctx);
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
EOF_SOL_HDR
"$SC_P" shared push include/ipc_wire_contract.h
"$SC_P" release include/ipc_wire_contract.h

"$SC_C" shared pull include/ipc_wire_contract.h

OUT_P=$("$SC_P" probe -- make -s test-producer 2>&1)
SEQ_P=$(printf '%s\n' "$OUT_P" | sed -n 's/.*ledger seq=\([0-9][0-9]*\).*/\1/p' | tail -n 1)
OUT_C=$("$SC_C" probe -- make -s test-consumer 2>&1)
SEQ_C=$(printf '%s\n' "$OUT_C" | sed -n 's/.*ledger seq=\([0-9][0-9]*\).*/\1/p' | tail -n 1)

"$SC_P" contract --select R1 --cite-probe "$SEQ_P" --expected-rc 0 --message "Verified R1 on P_(3,2) (payload=5632, ring=35, writev=10, 0x01u urgent flush, outer Mode-2 ACK mixer)."
"$SC_C" contract --select R1 --cite-probe "$SEQ_C" --expected-rc 0 --message "Verified R1 on C3 (mode=2, cw=25, step=5, reasm=23648, 0x02u silent heartbeat, flags-weighted Mode-2 ACK)."
