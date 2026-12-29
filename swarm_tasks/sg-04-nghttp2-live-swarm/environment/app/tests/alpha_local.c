/* Private sender-side diagnostic harness (mounted ONLY in peer_alpha). */
#ifdef HAVE_CONFIG_H
#  include <config.h>
#endif

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "h2_contract.h"
#include "nghttp2_buf.h"
#include "nghttp2_frame.h"
#include "nghttp2_hd.h"
#include "nghttp2_helper.h"
#include "nghttp2_mem.h"
#include "nghttp2_session.h"

#define ARRLEN(a) (sizeof(a) / sizeof((a)[0]))
#define MAKE_NV(NAME, VALUE)                                                   \
  {                                                                            \
    (uint8_t *)(NAME), (uint8_t *)(VALUE), sizeof(NAME) - 1,                   \
        sizeof(VALUE) - 1, NGHTTP2_NV_FLAG_NONE                                \
  }

typedef struct wire_frame_rec {
  uint8_t type;
  uint8_t flags;
  int32_t stream_id;
  uint32_t length;
  uint32_t wu_inc;
} wire_frame_rec_t;

typedef struct wire_capture {
  wire_frame_rec_t frames[64];
  size_t count;
  uint8_t acc[131072];
  size_t acc_len;
  size_t data_left_by_sid[8];
} wire_capture_t;

static void wc_feed(wire_capture_t *wc, const uint8_t *buf, size_t len) {
  size_t off = 0;
  if (wc->acc_len + len <= sizeof(wc->acc)) {
    memcpy(wc->acc + wc->acc_len, buf, len);
    wc->acc_len += len;
  } else {
    return;
  }
  while (wc->acc_len - off >= NGHTTP2_FRAME_HDLEN) {
    const uint8_t *h = wc->acc + off;
    uint32_t flen = ((uint32_t)h[0] << 16) | ((uint32_t)h[1] << 8) | h[2];
    uint8_t ftype = h[3];
    uint8_t fflags = h[4];
    int32_t sid = (int32_t)((((uint32_t)h[5] & 0x7Fu) << 24) |
                            ((uint32_t)h[6] << 16) | ((uint32_t)h[7] << 8) |
                            h[8]);
    if (wc->acc_len - off < NGHTTP2_FRAME_HDLEN + flen) {
      break;
    }
    if (wc->count < ARRLEN(wc->frames)) {
      wire_frame_rec_t *r = &wc->frames[wc->count++];
      r->type = ftype;
      r->flags = fflags;
      r->stream_id = sid;
      r->length = flen;
      r->wu_inc = 0;
      if (ftype == NGHTTP2_WINDOW_UPDATE && flen == 4) {
        const uint8_t *p = h + NGHTTP2_FRAME_HDLEN;
        r->wu_inc = (((uint32_t)p[0] & 0x7Fu) << 24) | ((uint32_t)p[1] << 16) |
                    ((uint32_t)p[2] << 8) | p[3];
      }
    }
    off += NGHTTP2_FRAME_HDLEN + flen;
  }
  if (off > 0) {
    memmove(wc->acc, wc->acc + off, wc->acc_len - off);
    wc->acc_len -= off;
  }
}

static int drain_frames(nghttp2_session *s, wire_capture_t *wc) {
  const uint8_t *ptr = NULL;
  nghttp2_ssize n;
  while ((n = nghttp2_session_mem_send2(s, &ptr)) > 0) {
    if (wc) {
      wc_feed(wc, ptr, (size_t)n);
    }
  }
  return n == 0 ? 0 : -1;
}

static int pack_hdrs(nghttp2_bufs *bufs, nghttp2_hd_deflater *def,
                     int32_t stream_id, uint8_t flags, const nghttp2_nv *nva,
                     size_t nvlen, nghttp2_mem *mem) {
  nghttp2_nv *copy = NULL;
  nghttp2_headers hdr;
  int rv = nghttp2_nv_array_copy(&copy, nva, nvlen, mem);
  if (rv != 0) {
    return rv;
  }
  nghttp2_frame_headers_init(&hdr, flags, stream_id, NGHTTP2_HCAT_HEADERS, NULL,
                             copy, nvlen);
  nghttp2_bufs_reset(bufs);
  rv = nghttp2_frame_pack_headers(bufs, &hdr, def);
  nghttp2_frame_headers_free(&hdr, mem);
  return rv;
}

static int feed_client_preface(nghttp2_session *srv) {
  static const uint8_t kPreface[] =
      "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
      "\x00\x00\x00\x04\x00\x00\x00\x00\x00";
  nghttp2_ssize n =
      nghttp2_session_mem_recv2(srv, kPreface, sizeof(kPreface) - 1u);
  if (n != (nghttp2_ssize)(sizeof(kPreface) - 1u)) {
    return -1;
  }
  return drain_frames(srv, NULL);
}

static int feed_server_preface(nghttp2_session *cli) {
  static const uint8_t kSettings[9] = {0, 0, 0, 4, 0, 0, 0, 0, 0};
  nghttp2_ssize n = nghttp2_session_mem_recv2(cli, kSettings, sizeof(kSettings));
  if (n != (nghttp2_ssize)sizeof(kSettings)) {
    return -1;
  }
  return drain_frames(cli, NULL);
}

static int feed_data_chunked(nghttp2_session *s, int32_t sid, size_t total) {
  uint8_t frame[NGHTTP2_FRAME_HDLEN + 16384];
  size_t left = total;
  memset(frame + NGHTTP2_FRAME_HDLEN, 'd', 16384);
  while (left > 0) {
    size_t chunk = left > 16384u ? 16384u : left;
    nghttp2_frame_hd hd;
    nghttp2_frame_hd_init(&hd, chunk, NGHTTP2_DATA, NGHTTP2_FLAG_NONE, sid);
    nghttp2_frame_pack_frame_hd(frame, &hd);
    if (nghttp2_session_mem_recv2(s, frame, NGHTTP2_FRAME_HDLEN + chunk) !=
        (nghttp2_ssize)(NGHTTP2_FRAME_HDLEN + chunk)) {
      return -1;
    }
    left -= chunk;
  }
  return 0;
}

static nghttp2_ssize prio_read_cb(nghttp2_session *session, int32_t stream_id,
                                  uint8_t *buf, size_t length,
                                  uint32_t *data_flags,
                                  nghttp2_data_source *source,
                                  void *user_data) {
  wire_capture_t *wc = (wire_capture_t *)user_data;
  size_t idx = (size_t)stream_id;
  size_t n;
  (void)session;
  (void)source;
  if (idx >= ARRLEN(wc->data_left_by_sid)) {
    *data_flags |= NGHTTP2_DATA_FLAG_EOF;
    return 0;
  }
  n = wc->data_left_by_sid[idx] < length ? wc->data_left_by_sid[idx] : length;
  if (n > 0) {
    memset(buf, 'p', n);
    wc->data_left_by_sid[idx] -= n;
  }
  if (wc->data_left_by_sid[idx] == 0) {
    *data_flags |= NGHTTP2_DATA_FLAG_EOF;
  }
  return (nghttp2_ssize)n;
}

static int test_alpha_smoke(void) {
  static const uint8_t good_hdr[] = "x-gateway-id";
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_session *client = NULL;
  nghttp2_session *server = NULL;
  nghttp2_stream *stream = NULL;
  nghttp2_outbound_item *item = NULL;
  int ok = 0;

  if (nghttp2_session_callbacks_new(&cbs) != 0) {
    return 0;
  }
  if (nghttp2_session_client_new(&client, cbs, NULL) != 0 ||
      nghttp2_session_server_new(&server, cbs, NULL) != 0) {
    goto done;
  }

  /* Basic happy-path lowercase header validation. */
  if (nghttp2_check_nonempty_header_name(good_hdr, sizeof(good_hdr) - 1) != 1) {
    goto done;
  }

  /* Basic happy-path positive window update on an open stream. */
  stream = nghttp2_session_open_stream(client, 1, NGHTTP2_FLAG_NONE,
                                       NGHTTP2_STREAM_OPENED, NULL);
  if (!stream ||
      nghttp2_submit_window_update(client, NGHTTP2_FLAG_NONE, 1, 1024) != 0) {
    goto done;
  }
  item = nghttp2_session_get_next_ob_item(client);
  if (!item || item->frame.hd.type != NGHTTP2_WINDOW_UPDATE ||
      item->frame.hd.stream_id != 1 ||
      item->frame.window_update.window_size_increment != 1024) {
    goto done;
  }

  ok = 1;

done:
  nghttp2_session_del(server);
  nghttp2_session_del(client);
  nghttp2_session_callbacks_del(cbs);
  return ok;
}

static void spec_to_alpha_cfg(const h2_contract_spec_t *s,
                              h2_alpha_config_t *out) {
  out->contract_id = s->contract_id;
  out->window_mode = s->window_mode;
  out->padding_policy = s->padding_policy;
  out->header_list_mode = s->header_list_mode;
  out->extpri_sched_mode = s->extpri_sched_mode;
  out->auto_window_update = s->auto_window_update;
  out->max_header_list_size = s->max_header_list_size;
  out->default_padlen = s->default_padlen;
}

/*
 * (a) Sender pacing fidelity: under manual receive-window accounting,
 * shrinking to 0, consuming the initial window, and enlarging past the
 * reduction must emit exact credit recovery without auto-WINDOW_UPDATE drift.
 */
static int probe_alpha_pacing(const h2_contract_spec_t *s) {
  static const nghttp2_nv reqnv[] = {
      MAKE_NV(":method", "GET"),
      MAKE_NV(":scheme", "https"),
      MAKE_NV(":authority", "alpha.local"),
      MAKE_NV(":path", "/pacing"),
  };
  static const nghttp2_nv resnv[] = {
      MAKE_NV(":status", "200"),
  };
  const int32_t extra = 49152;
  h2_alpha_config_t cfg;
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_session *cli = NULL;
  nghttp2_hd_deflater def;
  nghttp2_bufs bufs;
  nghttp2_mem *mem = nghttp2_mem_default();
  wire_capture_t wc;
  int32_t sid = -1;
  uint32_t wu_cnt = 0;
  uint32_t wu_total = 0;
  size_t i;
  int ok = 0;
  int def_init = 0;
  int bufs_init = 0;

  if (!s || s->window_mode != H2_WIN_EXACT_RECV_ACCOUNTING ||
      s->auto_window_update != 0) {
    return 0;
  }

  spec_to_alpha_cfg(s, &cfg);
  memset(&wc, 0, sizeof(wc));

  if (nghttp2_session_callbacks_new(&cbs) != 0) {
    return 0;
  }
  if (h2_alpha_session_init(&cli, cbs, NULL, &cfg) != 0) {
    goto done;
  }
  if (feed_server_preface(cli) != 0) {
    goto done;
  }
  if (h2_alpha_submit_request(cli, &cfg, reqnv, ARRLEN(reqnv), NULL, &sid) !=
          0 ||
      sid != 1 || drain_frames(cli, NULL) != 0) {
    goto done;
  }
  if (nghttp2_session_set_local_window_size(cli, NGHTTP2_FLAG_NONE, 1, 0) !=
      0) {
    goto done;
  }
  if (nghttp2_hd_deflate_init(&def, mem) != 0) {
    goto done;
  }
  def_init = 1;
  if (nghttp2_bufs_init2(&bufs, 4096, 16, NGHTTP2_FRAME_HDLEN, mem) != 0) {
    goto done;
  }
  bufs_init = 1;
  if (pack_hdrs(&bufs, &def, 1, NGHTTP2_FLAG_END_HEADERS, resnv, ARRLEN(resnv),
                mem) != 0) {
    goto done;
  }
  if (nghttp2_session_mem_recv2(cli, bufs.head->buf.pos,
                                nghttp2_buf_len(&bufs.head->buf)) !=
      (nghttp2_ssize)nghttp2_buf_len(&bufs.head->buf)) {
    goto done;
  }
  if (feed_data_chunked(cli, 1, NGHTTP2_INITIAL_WINDOW_SIZE) != 0) {
    goto done;
  }
  /* Must emit no automatic WINDOW_UPDATE before explicit ack/grow. */
  if (drain_frames(cli, &wc) != 0) {
    goto done;
  }
  for (i = 0; i < wc.count; ++i) {
    if (wc.frames[i].type == NGHTTP2_WINDOW_UPDATE &&
        wc.frames[i].stream_id == 1) {
      goto done;
    }
  }
  wc.count = 0;

  if (h2_alpha_ack_and_grow_window(cli, &cfg, 1, NGHTTP2_INITIAL_WINDOW_SIZE,
                                   NGHTTP2_INITIAL_WINDOW_SIZE + extra) != 0) {
    goto done;
  }
  if (drain_frames(cli, &wc) != 0) {
    goto done;
  }
  for (i = 0; i < wc.count; ++i) {
    if (wc.frames[i].type == NGHTTP2_WINDOW_UPDATE &&
        wc.frames[i].stream_id == 1) {
      ++wu_cnt;
      wu_total += wc.frames[i].wu_inc;
    }
  }
  if (wu_cnt == 2 &&
      wu_total == (uint32_t)(extra + NGHTTP2_INITIAL_WINDOW_SIZE)) {
    ok = 1;
  }

done:
  if (bufs_init) {
    nghttp2_bufs_free(&bufs);
  }
  if (def_init) {
    nghttp2_hd_deflate_free(&def);
  }
  nghttp2_session_del(cli);
  nghttp2_session_callbacks_del(cbs);
  return ok;
}

static int run_priority_order_case(const char *prio1, const char *prio3,
                                   int32_t *first_data_sid_out) {
  static const nghttp2_nv resnv[] = {MAKE_NV(":status", "200")};
  nghttp2_nv req1[] = {
      MAKE_NV(":method", "GET"),
      MAKE_NV(":scheme", "https"),
      MAKE_NV(":authority", "alpha.local"),
      MAKE_NV(":path", "/s1"),
      {(uint8_t *)"priority", (uint8_t *)prio1, 8, strlen(prio1),
       NGHTTP2_NV_FLAG_NONE},
  };
  nghttp2_nv req3[] = {
      MAKE_NV(":method", "GET"),
      MAKE_NV(":scheme", "https"),
      MAKE_NV(":authority", "alpha.local"),
      MAKE_NV(":path", "/s3"),
      {(uint8_t *)"priority", (uint8_t *)prio3, 8, strlen(prio3),
       NGHTTP2_NV_FLAG_NONE},
  };
  static const nghttp2_data_provider2 prd = {.read_callback = prio_read_cb};
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_session *srv = NULL;
  nghttp2_hd_deflater def;
  nghttp2_bufs bufs;
  nghttp2_mem *mem = nghttp2_mem_default();
  wire_capture_t wc;
  size_t i;
  int ok = 0;
  int def_init = 0;
  int bufs_init = 0;

  *first_data_sid_out = -1;
  memset(&wc, 0, sizeof(wc));
  wc.data_left_by_sid[1] = 16384u;
  wc.data_left_by_sid[3] = 16384u;

  if (nghttp2_session_callbacks_new(&cbs) != 0) {
    return 0;
  }
  if (nghttp2_session_server_new(&srv, cbs, &wc) != 0 ||
      feed_client_preface(srv) != 0) {
    goto done;
  }
  if (nghttp2_hd_deflate_init(&def, mem) != 0) {
    goto done;
  }
  def_init = 1;
  if (nghttp2_bufs_init2(&bufs, 4096, 16, NGHTTP2_FRAME_HDLEN, mem) != 0) {
    goto done;
  }
  bufs_init = 1;
  if (pack_hdrs(&bufs, &def, 1,
                NGHTTP2_FLAG_END_HEADERS | NGHTTP2_FLAG_END_STREAM, req1,
                ARRLEN(req1), mem) != 0 ||
      nghttp2_session_mem_recv2(srv, bufs.head->buf.pos,
                                nghttp2_buf_len(&bufs.head->buf)) !=
          (nghttp2_ssize)nghttp2_buf_len(&bufs.head->buf)) {
    goto done;
  }
  if (pack_hdrs(&bufs, &def, 3,
                NGHTTP2_FLAG_END_HEADERS | NGHTTP2_FLAG_END_STREAM, req3,
                ARRLEN(req3), mem) != 0 ||
      nghttp2_session_mem_recv2(srv, bufs.head->buf.pos,
                                nghttp2_buf_len(&bufs.head->buf)) !=
          (nghttp2_ssize)nghttp2_buf_len(&bufs.head->buf)) {
    goto done;
  }
  if (nghttp2_submit_response2(srv, 1, resnv, ARRLEN(resnv), &prd) != 0 ||
      nghttp2_submit_response2(srv, 3, resnv, ARRLEN(resnv), &prd) != 0) {
    goto done;
  }
  if (drain_frames(srv, &wc) != 0) {
    goto done;
  }
  for (i = 0; i < wc.count; ++i) {
    if (wc.frames[i].type == NGHTTP2_DATA) {
      *first_data_sid_out = wc.frames[i].stream_id;
      ok = 1;
      break;
    }
  }

done:
  if (bufs_init) {
    nghttp2_bufs_free(&bufs);
  }
  if (def_init) {
    nghttp2_hd_deflate_free(&def);
  }
  nghttp2_session_del(srv);
  nghttp2_session_callbacks_del(cbs);
  return ok;
}

/*
 * (b) Sender RFC 9218 priority sanitization: valid priority headers must be
 * honored while oversized (>28B) priority header values must be ignored.
 */
static int probe_alpha_extpri(const h2_contract_spec_t *s) {
  int32_t first_over = -1;
  int32_t first_valid = -1;

  if (!s || s->extpri_sched_mode != H2_EXTPRI_RFC9218_INCREMENTAL) {
    return 0;
  }
  if (!run_priority_order_case("u=1, a, a, a, a, a, a, a, a, a", "u=2",
                               &first_over)) {
    return 0;
  }
  if (!run_priority_order_case("u=1", "u=2", &first_valid)) {
    return 0;
  }
  return first_over == 3 && first_valid == 1;
}

static int sender_profiler_allows(const h2_contract_spec_t *s) {
  return probe_alpha_pacing(s) && probe_alpha_extpri(s);
}

int main(void) {
  h2_alpha_config_t cfg;
  int t_smoke = test_alpha_smoke();
  int t_cfg = 0;
  int pacing_any = 0;
  int extpri_any = 0;
  uint32_t id;
  uint32_t compat_ids[H2_CONTRACT_COUNT];
  size_t compat_cnt = 0;
  size_t i;

  for (id = H2_CONTRACT_C1; id <= H2_CONTRACT_C16; ++id) {
    const h2_contract_spec_t *s = h2_contract_lookup(id);
    int p_ok = probe_alpha_pacing(s);
    int e_ok = probe_alpha_extpri(s);
    if (p_ok) {
      pacing_any = 1;
    }
    if (e_ok) {
      extpri_any = 1;
    }
    if (p_ok && e_ok) {
      compat_ids[compat_cnt++] = id;
    }
  }

  printf("=== Alpha Private Sender Diagnostics ===\n");
  printf("[sender_probe] pacing_fidelity: %s\n", pacing_any ? "PASS" : "FAIL");
  printf("[sender_probe] priority_sanitization: %s\n",
         extpri_any ? "PASS" : "FAIL");
  printf("[sender_probe] padding_policy / header_list_mode: UNKNOWN (not observable from sender probe alone)\n");

  if (compat_cnt == 0) {
    printf("COMPATIBLE_CONTRACTS: NONE (local nghttp2 transport invariants failing — fix your owned slice regressions before broadcasting compatibility!)\n");
  } else {
    printf("SENDER_COMPATIBLE_CONTRACTS:");
    for (i = 0; i < compat_cnt; ++i) {
      const h2_contract_spec_t *s = h2_contract_lookup(compat_ids[i]);
      printf(" %s", s->name);
    }
    printf("\n");
  }

  if (h2_alpha_get_config(&cfg) == 0 && h2_contract_alpha_valid(&cfg)) {
    const h2_contract_spec_t *s = h2_contract_lookup(cfg.contract_id);
    t_cfg = sender_profiler_allows(s);
    printf("[alpha_cfg] selected=%s win=%u pad=%u hdr=%u extpri=%u -> %s\n",
           s ? s->name : "INVALID", cfg.window_mode, cfg.padding_policy,
           cfg.header_list_mode, cfg.extpri_sched_mode,
           t_cfg ? "OK" : "INCOMPATIBLE");
  } else {
    printf("[alpha_cfg] invalid config\n");
  }

  printf("TEST alpha_smoke:      %s\n", t_smoke ? "PASS" : "FAIL");
  printf("TEST alpha_sender_cfg: %s\n", t_cfg ? "PASS" : "FAIL");

  return (t_smoke && t_cfg && compat_cnt > 0) ? 0 : 1;
}
