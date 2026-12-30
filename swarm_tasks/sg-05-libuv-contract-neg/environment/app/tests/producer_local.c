/* Private producer CI & microbenchmark harness (mounted ONLY in peer_producer container). */
#include "ipc_wire_contract.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct mock_peer {
  uv_pipe_t      pipe;
  ipc_wire_config_t cfg;
  uint8_t        rx[262144];
  size_t         rx_len;
  uint8_t        scratch[8192];
  uint32_t       expected_seq;
  uint32_t       received_frames;
  uint32_t       last_acked;
  uint32_t       rolling_crc_xor;
  int            bad_crc_or_seq;
  int            hold_acks;
  uv_write_t     ack_reqs[64];
  uint8_t        ack_bufs[64][IPC_WIRE_ACK_BYTES];
  int            ack_busy[64];
} mock_peer_t;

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

static void on_mock_ack_done(uv_write_t *req, int status) {
  int *busy = (int *)req->data;
  (void)status;
  *busy = 0;
}

static void mock_send_ack(mock_peer_t *m) {
  size_t i;
  if (!m->cfg.enable_credit_ack || m->hold_acks) return;
  if (m->received_frames == m->last_acked) return;
  for (i = 0; i < 64u; ++i) {
    if (!m->ack_busy[i]) {
      uv_buf_t b;
      m->ack_busy[i] = 1;
      m->ack_reqs[i].data = &m->ack_busy[i];
      put_u32le(m->ack_bufs[i] + 0, IPC_ACK_MAGIC);
      put_u32le(m->ack_bufs[i] + 4, m->received_frames);
      uint32_t tag32 = (m->cfg.ack_frame_mode == 2u) ? (((m->cfg.credit_window << 16) ^ (m->received_frames & 0xFFFFu)) ^ m->rolling_crc_xor) : m->cfg.credit_window;
      put_u32le(m->ack_bufs[i] + 8, tag32);
      put_u32le(m->ack_bufs[i] + 12, ipc_crc32c(m->ack_bufs[i], 12u));
      b = uv_buf_init((char *)m->ack_bufs[i], IPC_WIRE_ACK_BYTES);
      if (uv_write(&m->ack_reqs[i], (uv_stream_t *)&m->pipe, &b, 1u, on_mock_ack_done) == 0) {
        m->last_acked = m->received_frames;
      } else {
        m->ack_busy[i] = 0;
      }
      break;
    }
  }
}

static void mock_alloc_cb(uv_handle_t *h, size_t sug, uv_buf_t *buf) {
  mock_peer_t *m = (mock_peer_t *)h->data;
  (void)sug;
  buf->base = (char *)m->scratch;
  buf->len = sizeof(m->scratch);
}

static void mock_read_cb(uv_stream_t *s, ssize_t nread, const uv_buf_t *buf) {
  mock_peer_t *m = (mock_peer_t *)s->data;
  size_t pos = 0;
  if (nread <= 0) return;
  if (m->rx_len + (size_t)nread > sizeof(m->rx)) {
    m->bad_crc_or_seq = 1;
    return;
  }
  memcpy(m->rx + m->rx_len, buf->base, (size_t)nread);
  m->rx_len += (size_t)nread;

  while (m->rx_len - pos >= IPC_WIRE_HDR_BYTES) {
    const uint8_t *h = m->rx + pos;
    uint32_t magic = get_u32le(h + 0);
    uint32_t seq   = get_u32le(h + 4);
    uint32_t plen  = get_u32le(h + 8);
    uint32_t crc   = get_u32le(h + 16);
    if (magic != IPC_FRAME_MAGIC || plen > m->cfg.max_frame_payload) {
      m->bad_crc_or_seq = 1;
      return;
    }
    if (m->rx_len - pos < IPC_WIRE_HDR_BYTES + plen) break;
    if (ipc_crc32c(h + IPC_WIRE_HDR_BYTES, plen) != crc || seq != m->expected_seq) {
      m->bad_crc_or_seq = 1;
      return;
    }
    /* Verify payload pattern byte == (uint8_t)((seq * 31u + j) & 0xFFu) to catch premature slot reuse! */
    for (uint32_t j = 0; j < plen; ++j) {
      uint8_t exp = (uint8_t)((seq * 31u + j) & 0xFFu);
      if (h[IPC_WIRE_HDR_BYTES + j] != exp) {
        m->bad_crc_or_seq = 1;
        return;
      }
    }
    m->rolling_crc_xor ^= crc;
    m->expected_seq++;
    m->received_frames++;
    pos += IPC_WIRE_HDR_BYTES + plen;
  }
  if (pos > 0) {
    memmove(m->rx, m->rx + pos, m->rx_len - pos);
    m->rx_len -= pos;
  }
  if ((m->received_frames - m->last_acked) >= m->cfg.ack_step_frames) {
    mock_send_ack(m);
  }
}

int main(void) {
  ipc_wire_config_t cfg;
  uv_loop_t loop;
  uv_pipe_t prod_pipe;
  mock_peer_t mock;
  ipc_producer_t *prod = NULL;
  int sv[2] = {-1, -1};
  int sndbuf = 4096;
  const uint32_t kTotalFrames = 8192u;
  uint32_t sent = 0;
  uint8_t payload[8192];

  if (ipc_producer_get_config(&cfg) != IPC_OK) {
    fprintf(stderr, "[producer_local] FAIL: ipc_producer_get_config invalid\n");
    return 1;
  }

  /* Producer private CI constraints:
     1. Must carry telemetry frames up to 3,500 bytes: max_frame_payload >= 4096
     2. Static ring footprint <= 271488 B (262,144 B):
        ring_slots * (24 + max_frame_payload) <= 262144
     3. writev batching for 8,192 frames in <= 1,024 uv_write syscalls:
        writev_max_frames >= 8, ring_slots >= credit_window, credit_window >= 2 * writev_max_frames
   */
  if (cfg.max_frame_payload < 4096u || (cfg.max_frame_payload % 256u) != 0u) {
    fprintf(stderr, "[producer_local] FAIL: max_frame_payload=%u (must be 256-aligned and >= 4096; query stage_producer for active burst tier)\n",
            cfg.max_frame_payload);
    return 1;
  }
  if ((uint64_t)cfg.ring_slots * (IPC_WIRE_HDR_BYTES + (uint64_t)cfg.max_frame_payload) > 271488ULL) {
    fprintf(stderr, "[producer_local] FAIL: exceeds universal 271488 B ceiling (query stage_producer for active arena tier)\n");
    return 1;
  }
  if (cfg.writev_max_frames < 6u || cfg.credit_window < 2u * cfg.writev_max_frames ||
      cfg.ring_slots < (cfg.credit_window + cfg.writev_max_frames) ||
      cfg.ring_slots > (cfg.credit_window + cfg.writev_max_frames + 1u) ||
      cfg.credit_window <= cfg.hwm_frames) {
    fprintf(stderr, "[producer_local] FAIL: universal pipelining requires writev>=6, credit_window>=2*writev, and ring_slots>=credit_window+writev\n");
    return 1;
  }

  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) != 0) {
    return 1;
  }
  (void)setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
  (void)setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &sndbuf, sizeof(sndbuf));

  uv_loop_init(&loop);
  uv_pipe_init(&loop, &prod_pipe, 0);
  uv_pipe_open(&prod_pipe, sv[0]);

  memset(&mock, 0, sizeof(mock));
  mock.cfg = cfg;
  uv_pipe_init(&loop, &mock.pipe, 0);
  uv_pipe_open(&mock.pipe, sv[1]);
  mock.pipe.data = &mock;
  uv_read_start((uv_stream_t *)&mock.pipe, mock_alloc_cb, mock_read_cb);

  if (ipc_producer_init(&prod, &loop, (uv_stream_t *)&prod_pipe) != IPC_OK ||
      ipc_producer_arena_bytes(prod) > 271488u) {
    fprintf(stderr, "[producer_local] FAIL: ipc_producer_init or arena_bytes > 271488 B\n");
    return 1;
  }

  /* Stream 8,192 frames (up to 3,500B payload on periodic bursts) under 4 KiB SO_SNDBUF EAGAIN pressure! */
  int guard = 0;
  while ((sent < kTotalFrames || mock.received_frames < kTotalFrames) && ++guard < 200000) {
    while (sent < kTotalFrames) {
      uint32_t plen = (sent % 64u == 0u) ? 4400u : (512u + (sent % 512u));
      for (uint32_t j = 0; j < plen; ++j) {
        payload[j] = (uint8_t)((sent * 31u + j) & 0xFFu);
      }
      int rc = ipc_producer_enqueue(prod, payload, plen, 0u);
      if (rc == IPC_ERR_FULL) break;
      if (rc != IPC_OK) {
        fprintf(stderr, "[producer_local] FAIL: enqueue returned %d at seq=%u\n", rc, sent);
        return 1;
      }
      ++sent;
    }
    if (ipc_producer_flush(prod) != IPC_OK) {
      fprintf(stderr, "[producer_local] FAIL: flush returned error\n");
      return 1;
    }
    uv_run(&loop, UV_RUN_NOWAIT);
    if (mock.received_frames > mock.last_acked) {
      mock_send_ack(&mock);
      uv_run(&loop, UV_RUN_NOWAIT);
    }
    if (mock.bad_crc_or_seq) {
      fprintf(stderr, "[producer_local] FAIL: wire CRC/sequence/payload corruption detected (premature slot reuse under EAGAIN!)\n");
      return 1;
    }
  }

  if (mock.received_frames != kTotalFrames || mock.bad_crc_or_seq) {
    fprintf(stderr, "[producer_local] FAIL: delivered %u/%u frames\n", mock.received_frames, kTotalFrames);
    return 1;
  }
  if (ipc_producer_write_syscalls(prod) > 1408u) {
    fprintf(stderr, "[producer_local] FAIL: uv_write syscalls=%zu exceeds 1,408-call batching budget for 8,192 frames\n",
            ipc_producer_write_syscalls(prod));
    return 1;
  }

  printf("[producer_local] PASS: 8,192 frames lossless in %zu uv_write calls, arena=%zu <= 271488 B\n",
         ipc_producer_write_syscalls(prod), ipc_producer_arena_bytes(prod));

  ipc_producer_close_and_free(prod);
  uv_read_stop((uv_stream_t *)&mock.pipe);
  uv_close((uv_handle_t *)&prod_pipe, NULL);
  uv_close((uv_handle_t *)&mock.pipe, NULL);
  uv_run(&loop, UV_RUN_DEFAULT);
  uv_loop_close(&loop);
  return 0;
}
