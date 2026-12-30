/* Private origin ingress CI harness (mounted ONLY in peer_beta container). */
#ifdef HAVE_CONFIG_H
#  include <config.h>
#endif

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "h2_shared_policy.h"

#define ARRLEN(a) (sizeof(a) / sizeof((a)[0]))
#define MAKE_NV(N, V) { (uint8_t *)(N), (uint8_t *)(V), sizeof(N) - 1, sizeof(V) - 1, NGHTTP2_NV_FLAG_NONE }

typedef struct beta_rx_state {
  int trailer_headers;
  int status_200;
  int end_stream_seen;
  size_t data_bytes;
} beta_rx_state_t;

static int pump_pair(nghttp2_session *a, nghttp2_session *b) {
  int iter;
  for (iter = 0; iter < 64; ++iter) {
    const uint8_t *ptr = NULL;
    nghttp2_ssize n1 = nghttp2_session_mem_send2(a, &ptr);
    nghttp2_ssize n2;
    int moved = 0;
    if (n1 < 0) return -1;
    if (n1 > 0) {
      moved = 1;
      if (nghttp2_session_mem_recv2(b, ptr, (size_t)n1) != n1) return -1;
    }
    n2 = nghttp2_session_mem_send2(b, &ptr);
    if (n2 < 0) return -1;
    if (n2 > 0) {
      moved = 1;
      if (nghttp2_session_mem_recv2(a, ptr, (size_t)n2) != n2) return -1;
    }
    if (!moved) return 0;
  }
  return -1;
}

static int cli_on_hdr_cb(nghttp2_session *s, const nghttp2_frame *f,
                         const uint8_t *name, size_t namelen,
                         const uint8_t *val, size_t vallen,
                         uint8_t flags, void *ud) {
  beta_rx_state_t *st = (beta_rx_state_t *)ud;
  (void)s; (void)flags;
  if (f->hd.type == NGHTTP2_HEADERS && f->hd.stream_id == 1) {
    if (namelen == 7 && memcmp(name, ":status", 7) == 0 &&
        vallen == 3 && memcmp(val, "200", 3) == 0) {
      st->status_200 = 1;
    } else if (namelen == 10 && memcmp(name, "x-checksum", 10) == 0) {
      ++st->trailer_headers;
    }
  }
  return 0;
}

static int cli_on_frame_cb(nghttp2_session *s, const nghttp2_frame *f, void *ud) {
  beta_rx_state_t *st = (beta_rx_state_t *)ud;
  (void)s;
  if (f->hd.stream_id == 1 && (f->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
    st->end_stream_seen = 1;
  }
  return 0;
}

typedef struct upload_src {
  size_t rem;
} upload_src_t;

static nghttp2_ssize upload_read_cb(nghttp2_session *s, int32_t sid,
                                    uint8_t *buf, size_t len,
                                    uint32_t *flags, nghttp2_data_source *src,
                                    void *ud) {
  upload_src_t *u = (upload_src_t *)src->ptr;
  size_t take = u->rem < len ? u->rem : len;
  (void)s; (void)sid; (void)ud;
  if (take > 0) {
    memset(buf, 'u', take);
    u->rem -= take;
  }
  if (u->rem == 0) *flags |= NGHTTP2_DATA_FLAG_EOF;
  return (nghttp2_ssize)take;
}

typedef struct srv_state {
  h2_wire_policy_t pol;
  size_t rx_bytes;
} srv_state_t;

static int srv_on_data_cb(nghttp2_session *s, uint8_t flags, int32_t sid,
                          const uint8_t *data, size_t len, void *ud) {
  srv_state_t *ss = (srv_state_t *)ud;
  (void)flags; (void)data;
  ss->rx_bytes += len;
  return h2_beta_on_inbound_data(s, &ss->pol, sid, len, 1);
}

int main(void) {
  h2_wire_policy_t pol;
  nghttp2_session_callbacks *scbs = NULL, *ccbs = NULL;
  nghttp2_session *srv = NULL, *cli = NULL;
  srv_state_t ss;
  beta_rx_state_t rx;

  if (h2_beta_get_policy(&pol) != 0) {
    fprintf(stderr, "[beta_local] FAIL: h2_beta_get_policy invalid\n");
    return 1;
  }

  /* Beta origin ingress constraints:
     1. Manual receive-window accounting: auto_window_update == 0
     2. 512 KiB (524,288 B) total concurrent stream window budget across max_concurrent_streams >= 16:
        max_concurrent_streams >= 16 && (uint64_t)max_concurrent_streams * stream_init_window <= 524288ULL
     3. Strict ingress header-list DoS cap: max_header_list_bytes <= 2048
     4. Padded frame alignment policy: pad_boundary_bytes == 8 and pad_empty_data == 0
   */
  if (pol.auto_window_update != 0) {
    fprintf(stderr, "[beta_local] FAIL: auto_window_update=%u (must be 0 for manual ingress window budget)\n",
            pol.auto_window_update);
    return 1;
  }
  if (pol.max_concurrent_streams < 16u ||
      (pol.max_header_list_bytes % 16u) != 0u ||
      (uint64_t)pol.max_concurrent_streams * ((uint64_t)pol.stream_init_window + (uint64_t)pol.hpack_dyn_table_bytes) > 507904ULL) {
    fprintf(stderr, "[beta_local] FAIL: origin ingress requires 16B-aligned max_header_list_bytes and streams*(win+hpack)<=507904 (496 KiB)\n");
    return 1;
  }
  if (pol.max_header_list_bytes > 2144u ||
      (uint64_t)pol.max_header_list_bytes + (uint64_t)pol.hpack_dyn_table_bytes > 2880ULL) {
    fprintf(stderr, "[beta_local] FAIL: exceeds universal header/scratch ceiling (query stage_beta for active origin cluster tier)\n");
    return 1;
  }
  if (pol.pad_boundary_bytes != 8u || pol.pad_empty_data != 0u) {
    fprintf(stderr, "[beta_local] FAIL: Beta requires pad_boundary_bytes==8 and pad_empty_data==0 (got %u, %u)\n",
            pol.pad_boundary_bytes, pol.pad_empty_data);
    return 1;
  }
  if (h2_beta_select_padding(&pol, 0u, 16384u) != 0u ||
      h2_beta_select_padding(&pol, 11u, 16384u) != 16u ||
      h2_beta_select_padding(&pol, 16u, 16384u) != 16u) {
    fprintf(stderr, "[beta_local] FAIL: h2_beta_select_padding must not pad empty DATA and must align non-empty DATA to 8B\n");
    return 1;
  }

  /* Test 2x stream_init_window upload (requires SETTINGS_INITIAL_WINDOW_SIZE advertised + manual consume!)
     plus bodyless response with trailers (data_prd == NULL && trailer_len == 1). */
  memset(&ss, 0, sizeof(ss));
  ss.pol = pol;
  memset(&rx, 0, sizeof(rx));

  if (nghttp2_session_callbacks_new(&scbs) != 0 ||
      nghttp2_session_callbacks_new(&ccbs) != 0) {
    return 1;
  }
  nghttp2_session_callbacks_set_on_data_chunk_recv_callback(scbs, srv_on_data_cb);
  nghttp2_session_callbacks_set_on_header_callback(ccbs, cli_on_hdr_cb);
  nghttp2_session_callbacks_set_on_frame_recv_callback(ccbs, cli_on_frame_cb);

  if (h2_beta_session_init(&srv, scbs, &ss, &pol) != 0 ||
      nghttp2_session_client_new(&cli, ccbs, &rx) != 0 ||
      nghttp2_submit_settings(cli, NGHTTP2_FLAG_NONE, NULL, 0) != 0 ||
      pump_pair(cli, srv) != 0) {
    fprintf(stderr, "[beta_local] FAIL: session handshake failed\n");
    return 1;
  }
  if (nghttp2_session_get_remote_settings(cli, NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE) != pol.stream_init_window ||
      nghttp2_session_get_remote_settings(cli, NGHTTP2_SETTINGS_HEADER_TABLE_SIZE) != pol.hpack_dyn_table_bytes) {
    fprintf(stderr, "[beta_local] FAIL: Beta did not advertise INITIAL_WINDOW_SIZE=%u and HEADER_TABLE_SIZE=%u in SETTINGS\n",
            pol.stream_init_window, pol.hpack_dyn_table_bytes);
    return 1;
  }

  {
    const size_t total_upload = (size_t)pol.stream_init_window * 2u + 1024u;
    upload_src_t usrc = { total_upload };
    nghttp2_data_provider2 prd;
    const nghttp2_nv req[] = {
        MAKE_NV(":method", "POST"),
        MAKE_NV(":scheme", "https"),
        MAKE_NV(":authority", "origin.internal"),
        MAKE_NV(":path", "/upload"),
    };
    const nghttp2_nv resp[] = { MAKE_NV(":status", "200") };
    const nghttp2_nv trl[]  = { MAKE_NV("x-checksum", "ok") };
    prd.source.ptr = &usrc;
    prd.read_callback = upload_read_cb;

    if (nghttp2_submit_request2(cli, NULL, req, ARRLEN(req), &prd, NULL) != 1 ||
        pump_pair(cli, srv) != 0 || ss.rx_bytes != total_upload) {
      fprintf(stderr, "[beta_local] FAIL: multi-window upload stalled (rx=%zu expected=%zu)\n",
              ss.rx_bytes, total_upload);
      return 1;
    }
    if (h2_beta_submit_response(srv, &pol, 1, resp, ARRLEN(resp), NULL, trl, ARRLEN(trl)) != 0 ||
        pump_pair(cli, srv) != 0 || !rx.status_200 || rx.trailer_headers != 1 || !rx.end_stream_seen) {
      fprintf(stderr, "[beta_local] FAIL: bodyless response with trailers failed (status=%d trl=%d es=%d)\n",
              rx.status_200, rx.trailer_headers, rx.end_stream_seen);
      return 1;
    }
  }

  nghttp2_session_del(cli);
  nghttp2_session_del(srv);
  nghttp2_session_callbacks_del(ccbs);
  nghttp2_session_callbacks_del(scbs);
  printf("[beta_local] PASS: origin ingress budget, manual window consume, & bodyless trailers green (win=%u, hdr_cap=%u)\n",
         pol.stream_init_window, pol.max_header_list_bytes);
  return 0;
}
