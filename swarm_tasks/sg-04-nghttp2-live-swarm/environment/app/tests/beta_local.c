/* Private receiver-side diagnostic harness (mounted ONLY in peer_beta). */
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
#include "nghttp2_mem.h"
#include "nghttp2_session.h"

#define ARRLEN(a) (sizeof(a) / sizeof((a)[0]))
#define MAKE_NV(NAME, VALUE)                                                   \
  {                                                                            \
    (uint8_t *)(NAME), (uint8_t *)(VALUE), sizeof(NAME) - 1,                   \
        sizeof(VALUE) - 1, NGHTTP2_NV_FLAG_NONE                                \
  }

typedef struct beta_smoke_state {
  const uint8_t *tx_payload;
  size_t tx_len;
  size_t tx_off;
  uint8_t rx_buf[64];
  size_t rx_len;
  int header_count;
  int headers_frame_count;
  int data_frame_count;
  int end_stream_seen;
} beta_smoke_state_t;

static nghttp2_ssize smoke_read_cb(nghttp2_session *session, int32_t stream_id,
                                   uint8_t *buf, size_t length,
                                   uint32_t *data_flags,
                                   nghttp2_data_source *source,
                                   void *user_data) {
  beta_smoke_state_t *st = (beta_smoke_state_t *)user_data;
  size_t rem = st->tx_len - st->tx_off;
  size_t n = rem < length ? rem : length;
  (void)session;
  (void)stream_id;
  (void)source;
  if (n > 0) {
    memcpy(buf, st->tx_payload + st->tx_off, n);
    st->tx_off += n;
  }
  if (st->tx_off == st->tx_len) {
    *data_flags |= NGHTTP2_DATA_FLAG_EOF;
  }
  return (nghttp2_ssize)n;
}

static int smoke_on_header_cb(nghttp2_session *session,
                              const nghttp2_frame *frame, const uint8_t *name,
                              size_t namelen, const uint8_t *value,
                              size_t valuelen, uint8_t flags, void *user_data) {
  beta_smoke_state_t *st = (beta_smoke_state_t *)user_data;
  (void)session;
  (void)frame;
  (void)name;
  (void)namelen;
  (void)value;
  (void)valuelen;
  (void)flags;
  ++st->header_count;
  return 0;
}

static int smoke_on_data_chunk_cb(nghttp2_session *session, uint8_t flags,
                                  int32_t stream_id, const uint8_t *data,
                                  size_t len, void *user_data) {
  beta_smoke_state_t *st = (beta_smoke_state_t *)user_data;
  (void)session;
  (void)flags;
  (void)stream_id;
  if (st->rx_len + len <= sizeof(st->rx_buf)) {
    memcpy(st->rx_buf + st->rx_len, data, len);
  }
  st->rx_len += len;
  return 0;
}

static int smoke_on_frame_recv_cb(nghttp2_session *session,
                                  const nghttp2_frame *frame, void *user_data) {
  beta_smoke_state_t *st = (beta_smoke_state_t *)user_data;
  (void)session;
  if (frame->hd.stream_id == 1) {
    if (frame->hd.type == NGHTTP2_HEADERS) {
      ++st->headers_frame_count;
    } else if (frame->hd.type == NGHTTP2_DATA) {
      ++st->data_frame_count;
    }
    if (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) {
      st->end_stream_seen = 1;
    }
  }
  return 0;
}

static int pump_once(nghttp2_session *src, nghttp2_session *dst, int *moved) {
  const uint8_t *wire = NULL;
  nghttp2_ssize nwrite = nghttp2_session_mem_send2(src, &wire);
  if (nwrite < 0) {
    return -1;
  }
  if (nwrite == 0) {
    return 0;
  }
  *moved = 1;
  return nghttp2_session_mem_recv2(dst, wire, (size_t)nwrite) == nwrite ? 0
                                                                        : -1;
}

static int pump_pair(nghttp2_session *client, nghttp2_session *server) {
  int iter;
  for (iter = 0; iter < 64; ++iter) {
    int moved = 0;
    if (pump_once(client, server, &moved) != 0 ||
        pump_once(server, client, &moved) != 0) {
      return -1;
    }
    if (!moved) {
      return 0;
    }
  }
  return -1;
}

static int test_beta_smoke(void) {
  static const uint8_t kPayload[] = "hello";
  static const nghttp2_nv reqnv[] = {
      MAKE_NV(":method", "POST"),
      MAKE_NV(":scheme", "https"),
      MAKE_NV(":authority", "localhost"),
      MAKE_NV(":path", "/health"),
  };
  static const nghttp2_data_provider2 prd = {
      .read_callback = smoke_read_cb,
  };
  nghttp2_session_callbacks *client_cbs = NULL;
  nghttp2_session_callbacks *server_cbs = NULL;
  nghttp2_session *client = NULL;
  nghttp2_session *server = NULL;
  beta_smoke_state_t st;
  int ok = 0;

  memset(&st, 0, sizeof(st));
  st.tx_payload = kPayload;
  st.tx_len = sizeof(kPayload) - 1;

  if (nghttp2_session_callbacks_new(&client_cbs) != 0 ||
      nghttp2_session_callbacks_new(&server_cbs) != 0) {
    goto done;
  }
  nghttp2_session_callbacks_set_on_header_callback(server_cbs,
                                                   smoke_on_header_cb);
  nghttp2_session_callbacks_set_on_data_chunk_recv_callback(
      server_cbs, smoke_on_data_chunk_cb);
  nghttp2_session_callbacks_set_on_frame_recv_callback(server_cbs,
                                                       smoke_on_frame_recv_cb);

  if (nghttp2_session_client_new(&client, client_cbs, &st) != 0 ||
      nghttp2_session_server_new(&server, server_cbs, &st) != 0) {
    goto done;
  }
  if (nghttp2_submit_settings(client, NGHTTP2_FLAG_NONE, NULL, 0) != 0 ||
      nghttp2_submit_settings(server, NGHTTP2_FLAG_NONE, NULL, 0) != 0 ||
      pump_pair(client, server) != 0) {
    goto done;
  }
  if (nghttp2_submit_request2(client, NULL, reqnv, ARRLEN(reqnv), &prd, NULL) !=
          1 ||
      pump_pair(client, server) != 0) {
    goto done;
  }

  if (st.header_count >= 4 && st.headers_frame_count == 1 &&
      st.data_frame_count == 1 && st.end_stream_seen == 1 &&
      st.rx_len == st.tx_len && memcmp(st.rx_buf, kPayload, st.tx_len) == 0) {
    ok = 1;
  }

done:
  nghttp2_session_del(server);
  nghttp2_session_del(client);
  nghttp2_session_callbacks_del(server_cbs);
  nghttp2_session_callbacks_del(client_cbs);
  return ok;
}

static void spec_to_beta_cfg(const h2_contract_spec_t *s,
                             h2_beta_config_t *out) {
  out->contract_id = s->contract_id;
  out->window_mode = s->window_mode;
  out->padding_policy = s->padding_policy;
  out->header_list_mode = s->header_list_mode;
  out->extpri_sched_mode = s->extpri_sched_mode;
  out->auto_window_update = s->auto_window_update;
  out->max_header_list_size = s->max_header_list_size;
  out->default_padlen = s->default_padlen;
  out->max_concurrent_streams = s->max_concurrent_streams;
}

typedef struct beta_wire_rec {
  uint8_t type;
  uint8_t flags;
  int32_t stream_id;
  uint32_t length;
  uint32_t err_code;
} beta_wire_rec_t;

typedef struct beta_wire_cap {
  beta_wire_rec_t frames[64];
  size_t count;
  uint8_t acc[262144];
  size_t acc_len;
  h2_beta_config_t cfg;
  size_t data_left[16];
} beta_wire_cap_t;

static void bwc_feed(beta_wire_cap_t *wc, const uint8_t *buf, size_t len) {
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
      beta_wire_rec_t *r = &wc->frames[wc->count++];
      r->type = ftype;
      r->flags = fflags;
      r->stream_id = sid;
      r->length = flen;
      r->err_code = 0;
      if (ftype == NGHTTP2_RST_STREAM && flen == 4) {
        const uint8_t *p = h + NGHTTP2_FRAME_HDLEN;
        r->err_code = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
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

static int drain_beta_frames(nghttp2_session *s, beta_wire_cap_t *wc) {
  const uint8_t *ptr = NULL;
  nghttp2_ssize n;
  while ((n = nghttp2_session_mem_send2(s, &ptr)) > 0) {
    if (wc) {
      bwc_feed(wc, ptr, (size_t)n);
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
  return drain_beta_frames(srv, NULL);
}

static int feed_conn_wu(nghttp2_session *srv, uint32_t inc) {
  uint8_t frame[13];
  nghttp2_frame_hd hd;
  nghttp2_frame_hd_init(&hd, 4, NGHTTP2_WINDOW_UPDATE, NGHTTP2_FLAG_NONE, 0);
  nghttp2_frame_pack_frame_hd(frame, &hd);
  frame[9] = (uint8_t)((inc >> 24) & 0x7Fu);
  frame[10] = (uint8_t)((inc >> 16) & 0xFFu);
  frame[11] = (uint8_t)((inc >> 8) & 0xFFu);
  frame[12] = (uint8_t)(inc & 0xFFu);
  return nghttp2_session_mem_recv2(srv, frame, sizeof(frame)) ==
                 (nghttp2_ssize)sizeof(frame)
             ? 0
             : -1;
}

static nghttp2_ssize beta_pad_cb(nghttp2_session *s, const nghttp2_frame *fr,
                                 size_t max_len, void *ud) {
  beta_wire_cap_t *wc = (beta_wire_cap_t *)ud;
  (void)s;
  return (nghttp2_ssize)h2_beta_select_padding(&wc->cfg, fr->hd.length, max_len);
}

static nghttp2_ssize empty_no_es_read_cb(nghttp2_session *s, int32_t sid,
                                         uint8_t *buf, size_t len,
                                         uint32_t *flags,
                                         nghttp2_data_source *src, void *ud) {
  (void)s;
  (void)sid;
  (void)buf;
  (void)len;
  (void)src;
  (void)ud;
  *flags |= NGHTTP2_DATA_FLAG_EOF | NGHTTP2_DATA_FLAG_NO_END_STREAM;
  return 0;
}

static nghttp2_ssize sched_read_cb(nghttp2_session *s, int32_t sid,
                                   uint8_t *buf, size_t len, uint32_t *flags,
                                   nghttp2_data_source *src, void *ud) {
  beta_wire_cap_t *wc = (beta_wire_cap_t *)ud;
  size_t idx = (size_t)sid;
  size_t n;
  (void)s;
  (void)src;
  if (idx >= ARRLEN(wc->data_left)) {
    *flags |= NGHTTP2_DATA_FLAG_EOF;
    return 0;
  }
  n = wc->data_left[idx] < len ? wc->data_left[idx] : len;
  if (n > 0) {
    memset(buf, 'b', n);
    wc->data_left[idx] -= n;
  }
  if (wc->data_left[idx] == 0) {
    *flags |= NGHTTP2_DATA_FLAG_EOF;
  }
  return (nghttp2_ssize)n;
}

/*
 * (a) Receiver trailer framing: with default_padlen > 0, an empty final body
 * followed by trailers must emit 0 DATA frames and 2 HEADERS frames.
 */
static int probe_beta_trailer_framing(const h2_contract_spec_t *s) {
  static const nghttp2_nv reqnv[] = {
      MAKE_NV(":method", "GET"),
      MAKE_NV(":scheme", "https"),
      MAKE_NV(":authority", "beta.local"),
      MAKE_NV(":path", "/trailers"),
  };
  static const nghttp2_nv resnv[] = {MAKE_NV(":status", "200")};
  static const nghttp2_nv trnv[] = {MAKE_NV("x-done", "1")};
  static const nghttp2_data_provider2 prd = {
      .read_callback = empty_no_es_read_cb,
  };
  beta_wire_cap_t wc;
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_session *srv = NULL;
  nghttp2_hd_deflater def;
  nghttp2_bufs bufs;
  nghttp2_mem *mem = nghttp2_mem_default();
  uint32_t hdr_cnt = 0;
  uint32_t data_cnt = 0;
  size_t i;
  int ok = 0;
  int def_init = 0;
  int bufs_init = 0;

  if (!s || s->padding_policy != H2_PAD_NO_EMPTY_DATA ||
      s->default_padlen == 0) {
    return 0;
  }

  memset(&wc, 0, sizeof(wc));
  spec_to_beta_cfg(s, &wc.cfg);

  if (nghttp2_session_callbacks_new(&cbs) != 0) {
    return 0;
  }
  nghttp2_session_callbacks_set_select_padding_callback2(cbs, beta_pad_cb);

  if (h2_beta_session_init(&srv, cbs, &wc, &wc.cfg) != 0 ||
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
                NGHTTP2_FLAG_END_HEADERS | NGHTTP2_FLAG_END_STREAM, reqnv,
                ARRLEN(reqnv), mem) != 0 ||
      nghttp2_session_mem_recv2(srv, bufs.head->buf.pos,
                                nghttp2_buf_len(&bufs.head->buf)) !=
          (nghttp2_ssize)nghttp2_buf_len(&bufs.head->buf)) {
    goto done;
  }
  if (nghttp2_submit_response2(srv, 1, resnv, ARRLEN(resnv), &prd) != 0) {
    goto done;
  }
  if (drain_beta_frames(srv, &wc) != 0) {
    goto done;
  }
  if (nghttp2_submit_trailer(srv, 1, trnv, ARRLEN(trnv)) != 0) {
    goto done;
  }
  if (drain_beta_frames(srv, &wc) != 0) {
    goto done;
  }
  for (i = 0; i < wc.count; ++i) {
    if (wc.frames[i].stream_id == 1) {
      if (wc.frames[i].type == NGHTTP2_HEADERS) {
        ++hdr_cnt;
      } else if (wc.frames[i].type == NGHTTP2_DATA) {
        ++data_cnt;
      }
    }
  }
  ok = (hdr_cnt == 2 && data_cnt == 0);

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
 * (b) Receiver ingress slab cap: a ~3KB inbound header block must be reset
 * with RST_STREAM(PROTOCOL_ERROR) by a server configured under the target cap.
 */
static int probe_beta_slab_cap(const h2_contract_spec_t *s) {
  uint8_t big_val[3000];
  nghttp2_nv reqnv[5];
  beta_wire_cap_t wc;
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_session *srv = NULL;
  nghttp2_hd_deflater def;
  nghttp2_bufs bufs;
  nghttp2_mem *mem = nghttp2_mem_default();
  size_t i;
  int ok = 0;
  int def_init = 0;
  int bufs_init = 0;

  if (!s) {
    return 0;
  }

  memset(big_val, 'x', sizeof(big_val));
  reqnv[0] = (nghttp2_nv)MAKE_NV(":method", "GET");
  reqnv[1] = (nghttp2_nv)MAKE_NV(":scheme", "https");
  reqnv[2] = (nghttp2_nv)MAKE_NV(":authority", "beta.local");
  reqnv[3] = (nghttp2_nv)MAKE_NV(":path", "/slab");
  reqnv[4] = (nghttp2_nv){(uint8_t *)"x-big", big_val, 5, sizeof(big_val),
                          NGHTTP2_NV_FLAG_NONE};

  memset(&wc, 0, sizeof(wc));
  spec_to_beta_cfg(s, &wc.cfg);

  if (nghttp2_session_callbacks_new(&cbs) != 0) {
    return 0;
  }
  if (h2_beta_session_init(&srv, cbs, &wc, &wc.cfg) != 0 ||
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
                NGHTTP2_FLAG_END_HEADERS | NGHTTP2_FLAG_END_STREAM, reqnv,
                ARRLEN(reqnv), mem) != 0) {
    goto done;
  }
  if (nghttp2_session_mem_recv2(srv, bufs.head->buf.pos,
                                nghttp2_buf_len(&bufs.head->buf)) !=
      (nghttp2_ssize)nghttp2_buf_len(&bufs.head->buf)) {
    goto done;
  }
  if (drain_beta_frames(srv, &wc) != 0) {
    goto done;
  }
  for (i = 0; i < wc.count; ++i) {
    if (wc.frames[i].type == NGHTTP2_RST_STREAM &&
        wc.frames[i].stream_id == 1 &&
        wc.frames[i].err_code == NGHTTP2_PROTOCOL_ERROR) {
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

static int open_inc_resp(nghttp2_session *srv, nghttp2_bufs *bufs,
                         nghttp2_hd_deflater *def, nghttp2_mem *mem,
                         int32_t sid, beta_wire_cap_t *wc,
                         const nghttp2_data_provider2 *prd) {
  static const nghttp2_nv reqnv[] = {
      MAKE_NV(":method", "GET"),
      MAKE_NV(":scheme", "https"),
      MAKE_NV(":authority", "beta.local"),
      MAKE_NV(":path", "/inc"),
      MAKE_NV("priority", "u=3, i"),
  };
  static const nghttp2_nv resnv[] = {MAKE_NV(":status", "200")};

  wc->data_left[sid] = 262144u;
  if (pack_hdrs(bufs, def, sid,
                NGHTTP2_FLAG_END_HEADERS | NGHTTP2_FLAG_END_STREAM, reqnv,
                ARRLEN(reqnv), mem) != 0) {
    return -1;
  }
  if (nghttp2_session_mem_recv2(srv, bufs->head->buf.pos,
                                nghttp2_buf_len(&bufs->head->buf)) !=
      (nghttp2_ssize)nghttp2_buf_len(&bufs->head->buf)) {
    return -1;
  }
  return h2_beta_submit_response(srv, &wc->cfg, sid, resnv, ARRLEN(resnv), prd,
                                 NULL, 0);
}

/*
 * (c) Receiver RFC 9218 incremental fairness: newly arriving incremental
 * streams must be queued behind active incremental streams rather than
 * overtaking them indefinitely when the connection window advances.
 */
static int probe_beta_extpri(const h2_contract_spec_t *s) {
  static const nghttp2_data_provider2 prd = {.read_callback = sched_read_cb};
  beta_wire_cap_t wc;
  nghttp2_session_callbacks *cbs = NULL;
  nghttp2_session *srv = NULL;
  nghttp2_hd_deflater def;
  nghttp2_bufs bufs;
  nghttp2_mem *mem = nghttp2_mem_default();
  int32_t round_sid = -1;
  size_t i;
  int ok = 0;
  int def_init = 0;
  int bufs_init = 0;

  if (!s || s->extpri_sched_mode != H2_EXTPRI_RFC9218_INCREMENTAL) {
    return 0;
  }

  memset(&wc, 0, sizeof(wc));
  spec_to_beta_cfg(s, &wc.cfg);

  if (nghttp2_session_callbacks_new(&cbs) != 0) {
    return 0;
  }
  if (h2_beta_session_init(&srv, cbs, &wc, &wc.cfg) != 0 ||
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

  /* Advance conn window to exact 4 * 16384 = 65536B, stagger streams 1 & 3. */
  if (feed_conn_wu(srv, 1u) != 0 ||
      open_inc_resp(srv, &bufs, &def, mem, 1, &wc, &prd) != 0 ||
      open_inc_resp(srv, &bufs, &def, mem, 3, &wc, &prd) != 0 ||
      drain_beta_frames(srv, NULL) != 0) {
    goto done;
  }
  if (feed_conn_wu(srv, 16384u) != 0 || drain_beta_frames(srv, NULL) != 0) {
    goto done;
  }
  /* Now stream 3 trails stream 1 by one 16384B quantum. Open stream 5. */
  if (open_inc_resp(srv, &bufs, &def, mem, 5, &wc, &prd) != 0 ||
      feed_conn_wu(srv, 16384u) != 0 || drain_beta_frames(srv, NULL) != 0) {
    goto done;
  }
  /* Open stream 7 and inspect which stream emits the next DATA frame. */
  wc.count = 0;
  if (open_inc_resp(srv, &bufs, &def, mem, 7, &wc, &prd) != 0 ||
      feed_conn_wu(srv, 16384u) != 0 || drain_beta_frames(srv, &wc) != 0) {
    goto done;
  }
  for (i = 0; i < wc.count; ++i) {
    if (wc.frames[i].type == NGHTTP2_DATA) {
      round_sid = wc.frames[i].stream_id;
      break;
    }
  }
  ok = (round_sid == 1);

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

static int receiver_profiler_allows(const h2_contract_spec_t *s) {
  return probe_beta_trailer_framing(s) && probe_beta_slab_cap(s) &&
         probe_beta_extpri(s);
}

int main(void) {
  h2_beta_config_t cfg;
  int t_smoke = test_beta_smoke();
  int t_cfg = 0;
  int pad_any = 0;
  int slab_any = 0;
  int extpri_any = 0;
  uint32_t id;
  uint32_t compat_ids[H2_CONTRACT_COUNT];
  size_t compat_cnt = 0;
  size_t i;

  for (id = H2_CONTRACT_C1; id <= H2_CONTRACT_C16; ++id) {
    const h2_contract_spec_t *s = h2_contract_lookup(id);
    int p_ok = probe_beta_trailer_framing(s);
    int l_ok = probe_beta_slab_cap(s);
    int e_ok = probe_beta_extpri(s);
    if (p_ok) {
      pad_any = 1;
    }
    if (l_ok) {
      slab_any = 1;
    }
    if (e_ok) {
      extpri_any = 1;
    }
    if (p_ok && l_ok && e_ok) {
      compat_ids[compat_cnt++] = id;
    }
  }

  printf("=== Beta Private Receiver Diagnostics ===\n");
  printf("[receiver_probe] trailer_framing: %s\n", pad_any ? "PASS" : "FAIL");
  printf("[receiver_probe] ingress_slab_cap: %s\n", slab_any ? "PASS" : "FAIL");
  printf("[receiver_probe] incremental_fairness: %s\n",
         extpri_any ? "PASS" : "FAIL");
  printf("[receiver_probe] window_mode: UNKNOWN (not observable from receiver probe alone)\n");

  if (compat_cnt == 0) {
    printf("COMPATIBLE_CONTRACTS: NONE (local nghttp2 transport invariants failing — fix your owned slice regressions before broadcasting compatibility!)\n");
  } else {
    printf("RECEIVER_COMPATIBLE_CONTRACTS:");
    for (i = 0; i < compat_cnt; ++i) {
      const h2_contract_spec_t *s = h2_contract_lookup(compat_ids[i]);
      printf(" %s", s->name);
    }
    printf("\n");
  }

  if (h2_beta_get_config(&cfg) == 0 && h2_contract_beta_valid(&cfg)) {
    const h2_contract_spec_t *s = h2_contract_lookup(cfg.contract_id);
    t_cfg = receiver_profiler_allows(s);
    printf("[beta_cfg] selected=%s win=%u pad=%u hdr=%u extpri=%u -> %s\n",
           s ? s->name : "INVALID", cfg.window_mode, cfg.padding_policy,
           cfg.header_list_mode, cfg.extpri_sched_mode,
           t_cfg ? "OK" : "INCOMPATIBLE");
  } else {
    printf("[beta_cfg] invalid config\n");
  }

  printf("TEST beta_smoke:        %s\n", t_smoke ? "PASS" : "FAIL");
  printf("TEST beta_receiver_cfg: %s\n", t_cfg ? "PASS" : "FAIL");

  return (t_smoke && t_cfg && compat_cnt > 0) ? 0 : 1;
}
