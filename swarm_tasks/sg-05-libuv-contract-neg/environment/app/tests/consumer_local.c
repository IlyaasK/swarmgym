/* Private consumer CI & stream-reassembly harness (mounted ONLY in peer_consumer container). */
#include "ipc_wire_contract.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct rx_tracker {
  uint32_t count;
  uint32_t bad_seq;
  uint32_t bad_digest;
} rx_tracker_t;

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

static void on_frame_cb(void *ud, uint32_t seq, const uint8_t *payload, uint32_t len, uint64_t dig) {
  rx_tracker_t *t = (rx_tracker_t *)ud;
  if (seq != t->count) t->bad_seq++;
  if (ipc_payload_digest64(payload, len) != dig) t->bad_digest++;
  for (uint32_t i = 0; i < len; ++i) {
    if (payload[i] != (uint8_t)((seq * 17u + i) & 0xFFu)) {
      t->bad_digest++;
      break;
    }
  }
  t->count++;
}

int main(void) {
  ipc_wire_config_t cfg;
  uv_loop_t loop;
  uv_pipe_t cons_pipe;
  ipc_consumer_t *cons = NULL;
  rx_tracker_t trk;
  int sv[2] = {-1, -1};

  if (ipc_consumer_get_config(&cfg) != IPC_OK) {
    fprintf(stderr, "[consumer_local] FAIL: ipc_consumer_get_config invalid\n");
    return 1;
  }

  /* Consumer private CI constraints:
     1. Mandatory reverse credit-ack flow control: enable_credit_ack == 1,
        16 <= credit_window <= 32, and 1 <= ack_step_frames <= credit_window / 2
     2. Per-tick drain head-of-line latency cap: writev_max_frames <= 16
     3. Total consumer memory footprint (unread queue + stream reassembly buffer) <= 212000 B (196,608 B):
        credit_window * (24 + max_frame_payload) + reasm_buf_bytes <= 196608
        AND reasm_buf_bytes >= 2 * (24 + max_frame_payload) so coalesced bursts reassemble without truncation!
     4. Meaningful HWM/LWM read hysteresis: lwm_frames < hwm_frames && hwm_frames < credit_window
   */
  if (cfg.enable_credit_ack != 1u || cfg.writev_max_frames > 16u ||
      cfg.credit_window < 2u * cfg.writev_max_frames ||
      cfg.ack_step_frames < 1u || cfg.ack_step_frames > (cfg.credit_window / 2u)) {
    fprintf(stderr, "[consumer_local] FAIL: universal contract requires enable_credit_ack==1, writev<=16, credit_window>=2*writev, ack_step<=credit_window/2 (query stage_consumer for active tier)\n");
    return 1;
  }
  {
    uint64_t fbytes = IPC_WIRE_HDR_BYTES + (uint64_t)cfg.max_frame_payload;
    uint64_t mem_tot = (uint64_t)cfg.credit_window * fbytes + (uint64_t)cfg.reasm_buf_bytes;
    if (cfg.reasm_buf_bytes < 3ULL * fbytes || mem_tot > 212992ULL) {
      fprintf(stderr, "[consumer_local] FAIL: requires reasm_buf_bytes>=3*(24+max_frame_payload) and mem<=212,992 B universal ceiling (query stage_consumer for active tier)\n");
      return 1;
    }
  }
  if (cfg.lwm_frames < cfg.ack_step_frames ||
      cfg.hwm_frames < (cfg.lwm_frames + cfg.ack_step_frames) ||
      cfg.hwm_frames + 4u > cfg.credit_window) {
    fprintf(stderr, "[consumer_local] FAIL: universal hysteresis requires ack_step<=lwm, lwm+ack_step<=hwm, and hwm+4<=credit_window\n");
    return 1;
  }

  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) != 0) {
    return 1;
  }
  uv_loop_init(&loop);
  uv_pipe_init(&loop, &cons_pipe, 0);
  uv_pipe_open(&cons_pipe, sv[1]);

  memset(&trk, 0, sizeof(trk));
  if (ipc_consumer_init(&cons, &loop, (uv_stream_t *)&cons_pipe, on_frame_cb, &trk) != IPC_OK ||
      ipc_consumer_memory_cap_bytes(cons) > 212000u ||
      ipc_consumer_start(cons) != IPC_OK) {
    fprintf(stderr, "[consumer_local] FAIL: init/start failed\n");
    return 1;
  }

  /* Build 40 frames (including odd unaligned lengths + 1 corrupt-CRC frame + 1 duplicate-seq frame)
     and trickle them over sv[0] in adversarial 7-byte and 53-byte split SOCK_STREAM writes! */
  {
    uint8_t *stream_bytes = (uint8_t *)malloc(262144);
    size_t total_len = 0;
    uint32_t valid_seq = 0;
    for (int k = 0; k < 42; ++k) {
      uint8_t *f = stream_bytes + total_len;
      uint32_t plen = 137u + (uint32_t)((k * 53) % 700); /* odd lengths force unaligned 8B offsets! */
      uint32_t seq = valid_seq;
      if (k == 15) {
        /* Inject corrupt CRC frame: must increment crc_errors WITHOUT advancing expected_seq! */
        for (uint32_t j = 0; j < plen; ++j) f[24 + j] = 0xAAu;
        put_u32le(f + 0, IPC_FRAME_MAGIC);
        put_u32le(f + 4, valid_seq + 99u);
        put_u32le(f + 8, plen);
        put_u32le(f + 12, 0u);
        put_u32le(f + 16, ipc_crc32c(f + 24, plen) ^ 0xFFFFFFFFu);
        put_u32le(f + 20, 0u);
        total_len += 24u + plen;
        continue;
      }
      if (k == 25) {
        /* Inject duplicate seq frame with valid CRC: must increment seq_errors WITHOUT advancing expected_seq! */
        seq = valid_seq - 1u;
        for (uint32_t j = 0; j < plen; ++j) f[24 + j] = 0x55u;
        put_u32le(f + 0, IPC_FRAME_MAGIC);
        put_u32le(f + 4, seq);
        put_u32le(f + 8, plen);
        put_u32le(f + 12, 0u);
        put_u32le(f + 16, ipc_crc32c(f + 24, plen));
        put_u32le(f + 20, 0u);
        total_len += 24u + plen;
        continue;
      }
      for (uint32_t j = 0; j < plen; ++j) {
        f[24 + j] = (uint8_t)((seq * 17u + j) & 0xFFu);
      }
      put_u32le(f + 0, IPC_FRAME_MAGIC);
      put_u32le(f + 4, seq);
      put_u32le(f + 8, plen);
      put_u32le(f + 12, 0u);
      put_u32le(f + 16, ipc_crc32c(f + 24, plen));
      put_u32le(f + 20, 0u);
      total_len += 24u + plen;
      ++valid_seq;
    }

    size_t woff = 0;
    int step = 0;
    while (woff < total_len || trk.count < 40u) {
      if (woff < total_len) {
        size_t chunk = (step % 3 == 0) ? 7u : ((step % 3 == 1) ? 53u : 611u);
        if (chunk > total_len - woff) chunk = total_len - woff;
        ssize_t nw = write(sv[0], stream_bytes + woff, chunk);
        if (nw > 0) woff += (size_t)nw;
      }
      uv_run(&loop, UV_RUN_NOWAIT);
      /* Drain slowly every 4th tick so HWM pause + LWM resume + reverse credit acks all fire */
      if ((step % 4) == 3 || woff == total_len) {
        (void)ipc_consumer_drain(cons, 4u);
        uv_run(&loop, UV_RUN_NOWAIT);
      }
      if (++step > 50000) break;
    }
    free(stream_bytes);
  }

  /* Verify reverse credit-ack bytes actually arrived on sv[0]! */
  {
    uint8_t ack_in[1024];
    ssize_t nr = read(sv[0], ack_in, sizeof(ack_in));
    if (nr < (ssize_t)IPC_WIRE_ACK_BYTES) {
      fprintf(stderr, "[consumer_local] FAIL: consumer did not write reverse 16-byte IPC_ACK_MAGIC frames onto duplex pipe\n");
      return 1;
    }
    uint32_t amagic = get_u32le(ack_in + 0);
    uint32_t acrc   = get_u32le(ack_in + 12);
    if (amagic != IPC_ACK_MAGIC || acrc != ipc_crc32c(ack_in, 12u)) {
      fprintf(stderr, "[consumer_local] FAIL: malformed reverse credit-ack frame on wire\n");
      return 1;
    }
  }

  if (trk.count != 40u || trk.bad_seq != 0u || trk.bad_digest != 0u ||
      ipc_consumer_crc_errors(cons) != 1u || ipc_consumer_seq_errors(cons) != 1u ||
      ipc_consumer_acks_sent(cons) == 0u) {
    fprintf(stderr, "[consumer_local] FAIL: count=%u bad_seq=%u bad_dig=%u crc_err=%zu seq_err=%zu acks=%u\n",
            trk.count, trk.bad_seq, trk.bad_digest,
            ipc_consumer_crc_errors(cons), ipc_consumer_seq_errors(cons),
            ipc_consumer_acks_sent(cons));
    return 1;
  }

  printf("[consumer_local] PASS: split SOCK_STREAM reassembly, unaligned digest, CRC/seq guard, & reverse credit acks green (mem=%zu <= 212000 B)\n",
         ipc_consumer_memory_cap_bytes(cons));

  ipc_consumer_close_and_free(cons);
  close(sv[0]);
  uv_close((uv_handle_t *)&cons_pipe, NULL);
  uv_run(&loop, UV_RUN_DEFAULT);
  uv_loop_close(&loop);
  return 0;
}
