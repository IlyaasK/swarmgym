/* Private sender/edge CI harness (mounted ONLY in peer_alpha container). */
#ifdef HAVE_CONFIG_H
#  include <config.h>
#endif

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "h2_shared_policy.h"

#define ARRLEN(a) (sizeof(a) / sizeof((a)[0]))
#define MAKE_NV(N, V) { (uint8_t *)(N), (uint8_t *)(V), sizeof(N) - 1, sizeof(V) - 1, NGHTTP2_NV_FLAG_NONE }

typedef struct alpha_cap {
  int skipped_preface;
  size_t total_wire_bytes;
  size_t headers_wire_bytes;
  uint32_t settings_seen;
  uint32_t adv_hdr_table;
  uint32_t adv_init_win;
  int saw_hdr_table;
  int saw_init_win;
  uint32_t wu_count;
  uint32_t wu_sum;
} alpha_cap_t;

static void feed_wire(alpha_cap_t *c, const uint8_t *buf, size_t len,
                      uint8_t *acc, size_t *acc_len) {
  size_t off = 0;
  if (*acc_len + len > 262144) return;
  memcpy(acc + *acc_len, buf, len);
  *acc_len += len;
  c->total_wire_bytes += len;
  if (!c->skipped_preface && *acc_len >= 24 &&
      memcmp(acc, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) == 0) {
    off = 24;
    c->skipped_preface = 1;
  }
  while (*acc_len - off >= 9) {
    const uint8_t *h = acc + off;
    uint32_t flen = ((uint32_t)h[0] << 16) | ((uint32_t)h[1] << 8) | h[2];
    uint8_t ftype = h[3];
    uint8_t fflags = h[4];
    if (*acc_len - off < 9u + flen) break;
    if (ftype == NGHTTP2_SETTINGS && (fflags & NGHTTP2_FLAG_ACK) == 0) {
      size_t p = 0;
      ++c->settings_seen;
      while (p + 6 <= flen) {
        const uint8_t *e = h + 9 + p;
        uint16_t sid = (uint16_t)(((uint16_t)e[0] << 8) | e[1]);
        uint32_t val = ((uint32_t)e[2] << 24) | ((uint32_t)e[3] << 16) |
                       ((uint32_t)e[4] << 8) | e[5];
        if (sid == NGHTTP2_SETTINGS_HEADER_TABLE_SIZE) {
          c->saw_hdr_table = 1;
          c->adv_hdr_table = val;
        } else if (sid == NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE) {
          c->saw_init_win = 1;
          c->adv_init_win = val;
        }
        p += 6;
      }
    } else if (ftype == NGHTTP2_HEADERS) {
      c->headers_wire_bytes += flen;
    } else if (ftype == NGHTTP2_WINDOW_UPDATE && flen == 4) {
      const uint8_t *w = h + 9;
      uint32_t inc = (((uint32_t)w[0] & 0x7Fu) << 24) | ((uint32_t)w[1] << 16) |
                     ((uint32_t)w[2] << 8) | w[3];
      ++c->wu_count;
      c->wu_sum += inc;
    }
    off += 9u + flen;
  }
  if (off > 0) {
    memmove(acc, acc + off, *acc_len - off);
    *acc_len -= off;
  }
}

static int drain(nghttp2_session *s, alpha_cap_t *c, uint8_t *acc, size_t *acc_len) {
  const uint8_t *ptr = NULL;
  nghttp2_ssize n;
  while ((n = nghttp2_session_mem_send2(s, &ptr)) > 0) {
    if (c) feed_wire(c, ptr, (size_t)n, acc, acc_len);
  }
  return n == 0 ? 0 : -1;
}

int main(void) {
  h2_wire_policy_t pol;
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_session *cli = NULL;
  alpha_cap_t cap;
  static uint8_t acc[262144];
  size_t acc_len = 0;
  int i;

  if (h2_alpha_get_policy(&pol) != 0) {
    fprintf(stderr, "[alpha_local] FAIL: h2_alpha_get_policy invalid\n");
    return 1;
  }

  /* Alpha edge sender constraints:
     1. Manual window credit pacing required: auto_window_update == 0
     2. 16 concurrent burst streams without initial window stall:
        max_concurrent_streams >= 16 and stream_init_window >= 16384 (multiple of 1024)
     3. 1600-byte canonical edge telemetry request header block must be accepted:
        max_header_list_bytes >= 1792
     4. HPACK dynamic compression efficiency across 8 repeated requests requires
        hpack_dyn_table_bytes >= 512 (and client SETTINGS/deflater must cap to hpack_dyn_table_bytes!)
     5. RFC 9218 incremental urgency interleaving requires extpri_quantum_bytes <= 2048,
        and empty DATA frames must not be padded when pad_empty_data == 0.
   */
  if (pol.auto_window_update != 0) {
    fprintf(stderr, "[alpha_local] FAIL: auto_window_update=%u (must be 0 for manual credit pacing)\n",
            pol.auto_window_update);
    return 1;
  }
  if (pol.max_concurrent_streams < 16u ||
      pol.stream_init_window < 8u * pol.extpri_quantum_bytes ||
      (pol.stream_init_window % 1024u) != 0u) {
    fprintf(stderr, "[alpha_local] FAIL: unit check requires streams>=16 and 1024-aligned stream_init_window>=8*extpri_quantum (got streams=%u win=%u quantum=%u; query stage_alpha for active cluster tier)\n",
            pol.max_concurrent_streams, pol.stream_init_window, pol.extpri_quantum_bytes);
    return 1;
  }
  if (pol.max_header_list_bytes < 1600u) {
    fprintf(stderr, "[alpha_local] FAIL: max_header_list_bytes=%u < 1600-byte unit baseline\n",
            pol.max_header_list_bytes);
    return 1;
  }
  if ((pol.hpack_dyn_table_bytes % 16u) != 0u ||
      (uint64_t)pol.max_concurrent_streams * (uint64_t)pol.hpack_dyn_table_bytes > 16384ULL) {
    fprintf(stderr, "[alpha_local] FAIL: edge HPACK slab requires 16B-aligned hpack_dyn_table_bytes and streams*hpack<=16384 (got streams=%u hpack=%u)\n",
            pol.max_concurrent_streams, pol.hpack_dyn_table_bytes);
    return 1;
  }
  if (pol.hpack_dyn_table_bytes < 512u) {
    fprintf(stderr, "[alpha_local] FAIL: hpack_dyn_table_bytes=%u < 512-byte HPACK compression floor\n",
            pol.hpack_dyn_table_bytes);
    return 1;
  }
  if (pol.extpri_quantum_bytes > 2048u) {
    fprintf(stderr, "[alpha_local] FAIL: extpri_quantum_bytes=%u > 2048-byte RFC 9218 urgency quantum ceiling\n",
            pol.extpri_quantum_bytes);
    return 1;
  }
  if (pol.pad_empty_data != 0u) {
    fprintf(stderr, "[alpha_local] FAIL: pad_empty_data=%u (must be 0)\n", pol.pad_empty_data);
    return 1;
  }

  /* Verify chunk_quantum and select_padding implementations */
  if (h2_alpha_chunk_quantum(&pol, 8192u) != pol.extpri_quantum_bytes ||
      h2_alpha_chunk_quantum(&pol, 300u) != 300u) {
    fprintf(stderr, "[alpha_local] FAIL: h2_alpha_chunk_quantum does not enforce pol.extpri_quantum_bytes\n");
    return 1;
  }
  if (pol.pad_boundary_bytes > 0u) {
    if (h2_alpha_select_padding(&pol, 0u, 16384u) != 0u) {
      fprintf(stderr, "[alpha_local] FAIL: h2_alpha_select_padding padded a 0-byte DATA frame\n");
      return 1;
    }
    size_t p13 = h2_alpha_select_padding(&pol, 13u, 16384u);
    size_t p_aligned = h2_alpha_select_padding(&pol, pol.pad_boundary_bytes * 2u, 16384u);
    if (p13 < 13u || (p13 % pol.pad_boundary_bytes) != 0u || p13 >= 13u + pol.pad_boundary_bytes ||
        p_aligned != pol.pad_boundary_bytes * 2u) {
      fprintf(stderr, "[alpha_local] FAIL: h2_alpha_select_padding(13) returned %zu (must align to boundary %u)\n",
              p13, pol.pad_boundary_bytes);
      return 1;
    }
  }

  /* Verify session init advertises SETTINGS_HEADER_TABLE_SIZE & INITIAL_WINDOW_SIZE
     and caps deflater dynamic table while achieving <= 320B across 8 repeated header blocks. */
  memset(&cap, 0, sizeof(cap));
  if (nghttp2_session_callbacks_new(&cbs) != 0 ||
      h2_alpha_session_init(&cli, cbs, NULL, &pol) != 0) {
    fprintf(stderr, "[alpha_local] FAIL: h2_alpha_session_init failed\n");
    return 1;
  }
  {
    /* Peer server preface advertising smaller dynamic table = pol.hpack_dyn_table_bytes */
    uint8_t srv_preface[15] = {
        0, 0, 6, 4, 0, 0, 0, 0, 0,
        0, 1,
        (uint8_t)((pol.hpack_dyn_table_bytes >> 24) & 0xFFu),
        (uint8_t)((pol.hpack_dyn_table_bytes >> 16) & 0xFFu),
        (uint8_t)((pol.hpack_dyn_table_bytes >> 8) & 0xFFu),
        (uint8_t)(pol.hpack_dyn_table_bytes & 0xFFu),
    };
    if (nghttp2_session_mem_recv2(cli, srv_preface, sizeof(srv_preface)) != (nghttp2_ssize)sizeof(srv_preface) ||
        drain(cli, &cap, acc, &acc_len) != 0) {
      fprintf(stderr, "[alpha_local] FAIL: client preface exchange failed\n");
      return 1;
    }
  }
  if (!cap.saw_hdr_table || cap.adv_hdr_table != pol.hpack_dyn_table_bytes ||
      !cap.saw_init_win || cap.adv_init_win != pol.stream_init_window) {
    fprintf(stderr, "[alpha_local] FAIL: h2_alpha_session_init must advertise SETTINGS_HEADER_TABLE_SIZE=%u and SETTINGS_INITIAL_WINDOW_SIZE=%u\n",
            pol.hpack_dyn_table_bytes, pol.stream_init_window);
    return 1;
  }

  /* 8 repeated requests -> HPACK dynamic table must compress total HEADERS payload <= 320 bytes */
  cap.headers_wire_bytes = 0;
  for (i = 0; i < 8; ++i) {
    const nghttp2_nv req8[] = {
        MAKE_NV(":method", "POST"),
        MAKE_NV(":scheme", "https"),
        MAKE_NV(":authority", "edge-telemetry.internal.example"),
        MAKE_NV(":path", "/v4/ingest/metrics/batch"),
        MAKE_NV("x-service-auth", "bearer-token-alpha-edge-session-key-0123456789abcdef"),
    };
    int32_t sid = -1;
    if (h2_alpha_submit_request(cli, &pol, req8, ARRLEN(req8), NULL, &sid) != 0 ||
        drain(cli, &cap, acc, &acc_len) != 0) {
      fprintf(stderr, "[alpha_local] FAIL: repeated request submit failed\n");
      return 1;
    }
  }
  if (cap.headers_wire_bytes > 320u) {
    fprintf(stderr, "[alpha_local] FAIL: HPACK compression ratio too poor (%zu > 320 bytes across 8 requests)\n",
            cap.headers_wire_bytes);
    return 1;
  }

  /* Exact 1600-byte RFC 9113 wire header block must succeed */
  {
    char tok_a[800];
    char tok_b2[541];
    memset(tok_a, 'a', sizeof(tok_a));
    memset(tok_b2, 'b', sizeof(tok_b2));
    const nghttp2_nv big_nv[] = {
        MAKE_NV(":method", "GET"),
        MAKE_NV(":scheme", "https"),
        MAKE_NV(":authority", "a.io"),
        MAKE_NV(":path", "/t"),
        { (uint8_t *)"x-edge-ctx-a", (uint8_t *)tok_a, 12, sizeof(tok_a), NGHTTP2_NV_FLAG_NONE },
        { (uint8_t *)"x-edge-ctx-b", (uint8_t *)tok_b2, 12, sizeof(tok_b2), NGHTTP2_NV_FLAG_NONE },
    };
    int32_t bsid = -1;
    if (h2_rfc9113_nv_wire_bytes(big_nv, ARRLEN(big_nv)) != 1600u ||
        h2_alpha_submit_request(cli, &pol, big_nv, ARRLEN(big_nv), NULL, &bsid) != 0) {
      fprintf(stderr, "[alpha_local] FAIL: 1600-byte edge telemetry request rejected\n");
      nghttp2_session_del(cli);
      nghttp2_session_callbacks_del(cbs);
      return 1;
    }
  }

  nghttp2_session_del(cli);
  nghttp2_session_callbacks_del(cbs);
  printf("[alpha_local] PASS: edge sender constraints & nghttp2 session checks green (hdr_cap=%u, hpack=%u, win=%u, quantum=%u)\n",
         pol.max_header_list_bytes, pol.hpack_dyn_table_bytes, pol.stream_init_window, pol.extpri_quantum_bytes);
  return 0;
}
