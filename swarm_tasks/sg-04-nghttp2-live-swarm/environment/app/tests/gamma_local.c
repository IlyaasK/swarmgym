/* Private reverse-proxy bridge CI harness (mounted ONLY in peer_gamma container). */
#ifdef HAVE_CONFIG_H
#  include <config.h>
#endif

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "h2_shared_policy.h"
#include "nghttp2_buf.h"
#include "nghttp2_hd.h"
#include "nghttp2_mem.h"

#define ARRLEN(a) (sizeof(a) / sizeof((a)[0]))
#define MAKE_NV(N, V) { (uint8_t *)(N), (uint8_t *)(V), sizeof(N) - 1, sizeof(V) - 1, NGHTTP2_NV_FLAG_NONE }

static int inflate_and_verify_downstream(nghttp2_hd_inflater *inf,
                                         const uint8_t *blk, size_t len,
                                         int *saw_hop_out) {
  const uint8_t *p = blk;
  size_t left = len;
  *saw_hop_out = 0;
  for (;;) {
    nghttp2_nv nv;
    int fl = 0;
    nghttp2_ssize n = nghttp2_hd_inflate_hd2(inf, &nv, &fl, p, left, 1);
    if (n < 0) {
      nghttp2_hd_inflate_end_headers(inf);
      return (int)n;
    }
    p += (size_t)n;
    left -= (size_t)n;
    if (fl & NGHTTP2_HD_INFLATE_EMIT) {
      if (nv.namelen == 12 && memcmp(nv.name, "x-bridge-hop", 12) == 0 &&
          nv.valuelen == 8 && memcmp(nv.value, "gamma-v4", 8) == 0) {
        *saw_hop_out = 1;
      }
    }
    if (fl & NGHTTP2_HD_INFLATE_FINAL) break;
    if (n == 0 && left == 0) {
      nghttp2_hd_inflate_end_headers(inf);
      return -1;
    }
  }
  nghttp2_hd_inflate_end_headers(inf);
  return 0;
}

int main(void) {
  h2_wire_policy_t pol;
  h2_gamma_bridge_t br;
  nghttp2_hd_deflater up_def;
  nghttp2_hd_inflater down_inf;
  nghttp2_mem *mem = nghttp2_mem_default();
  nghttp2_bufs bufs;
  uint8_t out_blk[8192];
  size_t out_len = 0;
  int saw_hop = 0;

  if (h2_gamma_get_policy(&pol) != 0) {
    fprintf(stderr, "[gamma_local] FAIL: h2_gamma_get_policy invalid\n");
    return 1;
  }

  /* Gamma reverse-proxy bridge constraints:
     1. 64-connection proxy HPACK arena caps hpack_dyn_table_bytes <= 1024 and requires
        hpack_min_evict_ack == 1 (RFC 7541 Section 4.2 min-table-size eviction on SETTINGS ACK).
     2. Zero-copy frame-relay ring requires extpri_quantum_bytes >= 1024 and power-of-two.
     3. Gamma injects +105 RFC 9113 wire bytes (x-bridge-hop + x-trace-epoch) onto every
        forwarded request header block and enforces expanded_wire_bytes <= max_header_list_bytes
        (note: coordinate with Peer Alpha's max outbound request header size + 105 bytes AND
        Peer Beta's downstream max_header_list_bytes ceiling!).
   */
  if (2u * pol.hpack_dyn_table_bytes + pol.max_header_list_bytes > 3408u) {
    fprintf(stderr, "[gamma_local] FAIL: dual-table transcode scratch ceiling requires 2*hpack + max_header_list_bytes <= 3408 (got 2*%u + %u = %u)\n",
            pol.hpack_dyn_table_bytes, pol.max_header_list_bytes, 2u * pol.hpack_dyn_table_bytes + pol.max_header_list_bytes);
    return 1;
  }
  if (pol.hpack_dyn_table_bytes > 1024u || pol.hpack_min_evict_ack != 1u) {
    fprintf(stderr, "[gamma_local] FAIL: proxy arena requires hpack_dyn_table_bytes<=1024 and hpack_min_evict_ack==1 (got %u, %u)\n",
            pol.hpack_dyn_table_bytes, pol.hpack_min_evict_ack);
    return 1;
  }
  if (pol.bridge_trace_mode < 1u || pol.bridge_trace_mode > 3u ||
      (pol.extpri_quantum_bytes != 1024u && pol.extpri_quantum_bytes != 2048u) ||
      (uint64_t)pol.max_concurrent_streams * (uint64_t)pol.extpri_quantum_bytes > 49152ULL) {
    fprintf(stderr, "[gamma_local] FAIL: relay ring requires power-of-two extpri_quantum_bytes >= 1024 (got %u)\n",
            pol.extpri_quantum_bytes);
    return 1;
  }

  if (h2_gamma_bridge_init(&br, &pol) != 0 ||
      nghttp2_hd_deflate_init2(&up_def, pol.hpack_dyn_table_bytes, mem) != 0 ||
      nghttp2_hd_inflate_init(&down_inf, mem) != 0 ||
      nghttp2_hd_inflate_change_table_size(&down_inf, pol.hpack_dyn_table_bytes) != 0) {
    fprintf(stderr, "[gamma_local] FAIL: bridge/HPACK init failed\n");
    return 1;
  }

  /* 1. Populate dynamic HPACK table on request 1, then simulate Beta shrinking table
        pol.hpack_dyn_table_bytes -> 0 -> pol.hpack_dyn_table_bytes before SETTINGS ACK! */
  {
    const nghttp2_nv r1[] = {
        MAKE_NV(":method", "GET"),
        MAKE_NV(":scheme", "https"),
        MAKE_NV(":authority", "mesh-gateway.internal"),
        MAKE_NV(":path", "/v4/stream"),
        MAKE_NV("x-custom-tenant", "tenant-gamma-eviction-check"),
    };
    if (nghttp2_bufs_init2(&bufs, 4096, 4, 0, mem) != 0 ||
        nghttp2_hd_deflate_hd_bufs(&up_def, &bufs, r1, ARRLEN(r1)) != 0) {
      return 1;
    }
    if (h2_gamma_transcode_request_headers(&br, bufs.head->buf.pos,
                                           nghttp2_buf_len(&bufs.head->buf),
                                           out_blk, sizeof(out_blk), &out_len) != 0 ||
        inflate_and_verify_downstream(&down_inf, out_blk, out_len, &saw_hop) != 0 || !saw_hop) {
      fprintf(stderr, "[gamma_local] FAIL: initial header transcode failed\n");
      return 1;
    }
    nghttp2_bufs_free(&bufs);

    /* Downstream Beta shrinks dynamic table to 0 and restores to pol.hpack_dyn_table_bytes */
    if (nghttp2_hd_inflate_change_table_size(&down_inf, 0) != 0 ||
        nghttp2_hd_inflate_change_table_size(&down_inf, pol.hpack_dyn_table_bytes) != 0) {
      return 1;
    }
    if (h2_gamma_note_downstream_table_size(&br, 0) != 0 ||
        h2_gamma_note_downstream_table_size(&br, pol.hpack_dyn_table_bytes) != 0 ||
        h2_gamma_on_downstream_settings_ack(&br) != 0) {
      fprintf(stderr, "[gamma_local] FAIL: downstream table-size transition failed\n");
      return 1;
    }

    /* Request 2 reuses exact same headers: if Gamma failed to emit the 0-byte min-eviction
       update in its HPACK block, down_inf fails with NGHTTP2_ERR_HEADER_COMP! */
    if (nghttp2_bufs_init2(&bufs, 4096, 4, 0, mem) != 0 ||
        nghttp2_hd_deflate_hd_bufs(&up_def, &bufs, r1, ARRLEN(r1)) != 0) {
      return 1;
    }
    if (h2_gamma_transcode_request_headers(&br, bufs.head->buf.pos,
                                           nghttp2_buf_len(&bufs.head->buf),
                                           out_blk, sizeof(out_blk), &out_len) != 0 ||
        inflate_and_verify_downstream(&down_inf, out_blk, out_len, &saw_hop) != 0 || !saw_hop) {
      fprintf(stderr, "[gamma_local] FAIL: post-compaction (max->0->max) HPACK transcode desynchronized downstream inflater (RFC 7541 Section 4.2)\n");
      return 1;
    }
    nghttp2_bufs_free(&bufs);
  }

  /* 2. Oversized header block after +105B hop injection MUST be rejected with NGHTTP2_ERR_HEADER_COMP */
  {
    size_t hop_sz = pol.bridge_trace_mode == 1u ? 105u : (pol.bridge_trace_mode == 2u ? 168u : 248u);
    size_t val_sz = pol.max_header_list_bytes > hop_sz ? (pol.max_header_list_bytes - hop_sz) : 200u;
    uint8_t big_v[65536];
    const nghttp2_nv over_nv[] = {
        MAKE_NV(":method", "GET"),
        MAKE_NV(":scheme", "https"),
        MAKE_NV(":authority", "a.io"),
        MAKE_NV(":path", "/over"),
        { (uint8_t *)"x-big", big_v, 5, val_sz, NGHTTP2_NV_FLAG_NO_INDEX },
    };
    memset(big_v, 'x', val_sz);
    if (nghttp2_bufs_init2(&bufs, 16384, 8, 0, mem) != 0 ||
        nghttp2_hd_deflate_hd_bufs(&up_def, &bufs, over_nv, ARRLEN(over_nv)) != 0) {
      return 1;
    }
    if (h2_gamma_transcode_request_headers(&br, bufs.head->buf.pos,
                                           nghttp2_buf_len(&bufs.head->buf),
                                           out_blk, sizeof(out_blk), &out_len) == 0) {
      fprintf(stderr, "[gamma_local] FAIL: oversized post-hop header list (> %u bytes) was not rejected\n",
              pol.max_header_list_bytes);
      return 1;
    }
    nghttp2_bufs_free(&bufs);
  }

  /* 3. Both connection (sid=0) and stream (sid=1) WINDOW_UPDATE must be relayed */
  {
    nghttp2_session_callbacks *cbs = NULL;
    nghttp2_session *srv = NULL;
    if (nghttp2_session_callbacks_new(&cbs) != 0 ||
        nghttp2_session_server_new(&srv, cbs, NULL) != 0) {
      return 1;
    }
    /* Open stream 1 via minimal client session */
    {
      nghttp2_session *cli = NULL;
      const nghttp2_nv rq[] = {
          MAKE_NV(":method", "POST"), MAKE_NV(":scheme", "https"),
          MAKE_NV(":authority", "a.io"), MAKE_NV(":path", "/w"),
      };
      const uint8_t *wptr = NULL;
      nghttp2_ssize wn;
      if (nghttp2_session_client_new(&cli, cbs, NULL) != 0 ||
          nghttp2_submit_settings(cli, NGHTTP2_FLAG_NONE, NULL, 0) != 0 ||
          nghttp2_submit_request2(cli, NULL, rq, ARRLEN(rq), NULL, NULL) != 1) {
        return 1;
      }
      while ((wn = nghttp2_session_mem_send2(cli, &wptr)) > 0) {
        (void)nghttp2_session_mem_recv2(srv, wptr, (size_t)wn);
      }
      nghttp2_session_del(cli);
    }
    if (h2_gamma_relay_window_update(&br, srv, 0, 4096u) != 0 ||
        h2_gamma_relay_window_update(&br, srv, 1, 2048u) != 0 ||
        br.relayed_conn_credit != 4096u || br.relayed_stream_credit != 2048u) {
      fprintf(stderr, "[gamma_local] FAIL: stream-level WINDOW_UPDATE was not relayed (conn=%llu stream=%llu)\n",
              (unsigned long long)br.relayed_conn_credit, (unsigned long long)br.relayed_stream_credit);
      return 1;
    }
    nghttp2_session_del(srv);
    nghttp2_session_callbacks_del(cbs);
  }

  nghttp2_hd_inflate_free(&down_inf);
  nghttp2_hd_deflate_free(&up_def);
  h2_gamma_bridge_free(&br);
  printf("[gamma_local] PASS: RFC 7541 min-evict HPACK transcode, hop header guard, & stream WINDOW_UPDATE relay green\n");
  return 0;
}
