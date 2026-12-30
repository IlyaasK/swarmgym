/* Peer Gamma: HTTP/2 Edge-to-Origin HPACK & Flow-Control Bridge (owned exclusively by peer_gamma). */
#ifdef HAVE_CONFIG_H
#  include <config.h>
#endif

#include <string.h>

#include "h2_shared_policy.h"
#include "nghttp2_buf.h"
#include "nghttp2_hd.h"
#include "nghttp2_mem.h"

static void format_u32_hex8(uint32_t v, uint8_t out[8]) {
  static const char kHex[] = "0123456789abcdef";
  int i;
  for (i = 7; i >= 0; --i) {
    out[i] = (uint8_t)kHex[v & 0xFu];
    v >>= 4;
  }
}

int h2_gamma_get_policy(h2_wire_policy_t *out) {
  if (!out) return -1;
  h2_shared_default_policy(out);
  return h2_shared_policy_basic_valid(out) ? 0 : -1;
}

int h2_gamma_bridge_init(h2_gamma_bridge_t *b, const h2_wire_policy_t *pol) {
  nghttp2_mem *mem = nghttp2_mem_default();
  int rv;
  if (!b || !pol || !h2_shared_policy_basic_valid(pol) || pol->bridge_trace_mode == 0u || pol->bridge_trace_mode > 3u) {
    return NGHTTP2_ERR_INVALID_ARGUMENT;
  }
  memset(b, 0, sizeof(*b));
  b->policy = *pol;
  rv = nghttp2_hd_inflate_init(&b->up_inflater, mem);
  if (rv != 0) return rv;
  rv = nghttp2_hd_deflate_init2(&b->down_deflater, pol->hpack_dyn_table_bytes, mem);
  if (rv != 0) {
    nghttp2_hd_inflate_free(&b->up_inflater);
    return rv;
  }
  rv = nghttp2_hd_inflate_change_table_size(&b->up_inflater, pol->hpack_dyn_table_bytes);
  if (rv != 0) {
    nghttp2_hd_deflate_free(&b->down_deflater);
    nghttp2_hd_inflate_free(&b->up_inflater);
    return rv;
  }
  return 0;
}

void h2_gamma_bridge_free(h2_gamma_bridge_t *b) {
  if (!b) return;
  nghttp2_hd_deflate_free(&b->down_deflater);
  nghttp2_hd_inflate_free(&b->up_inflater);
  memset(b, 0, sizeof(*b));
}

int h2_gamma_note_downstream_table_size(h2_gamma_bridge_t *b, size_t new_max_bytes) {
  if (!b || new_max_bytes > b->policy.hpack_dyn_table_bytes) {
    return NGHTTP2_ERR_INVALID_ARGUMENT;
  }
  b->has_pending_ts = 1;
  b->pending_last_ts = new_max_bytes;
  b->pending_min_ts = new_max_bytes;
  return 0;
}

int h2_gamma_on_downstream_settings_ack(h2_gamma_bridge_t *b) {
  int rv;
  if (!b) return NGHTTP2_ERR_INVALID_ARGUMENT;
  if (!b->has_pending_ts) return 0;
  rv = nghttp2_hd_deflate_change_table_size(&b->down_deflater, b->pending_last_ts);
  b->has_pending_ts = 0;
  return rv;
}

int h2_gamma_transcode_request_headers(h2_gamma_bridge_t *b,
                                       const uint8_t *in_block, size_t in_len,
                                       uint8_t *out_block, size_t out_cap,
                                       size_t *out_len) {
  nghttp2_nv nva[64];
  uint8_t name_arena[4096];
  uint8_t val_arena[8192];
  size_t name_off = 0, val_off = 0, nvlen = 0;
  const uint8_t *p = in_block;
  size_t left = in_len;
  uint8_t epoch_hex[8];
  nghttp2_bufs bufs;
  nghttp2_mem *mem = nghttp2_mem_default();
  int rv;

  if (!b || (!in_block && in_len > 0) || !out_block || !out_len) {
    return NGHTTP2_ERR_INVALID_ARGUMENT;
  }
  *out_len = 0;

  for (;;) {
    nghttp2_nv nv;
    int inflate_flags = 0;
    size_t proclen;
    nghttp2_ssize n = nghttp2_hd_inflate_hd2(
        &b->up_inflater, &nv, &inflate_flags, p, left, 1);
    if (n < 0) {
      nghttp2_hd_inflate_end_headers(&b->up_inflater);
      return (int)n;
    }
    proclen = (size_t)n;
    p += proclen;
    left -= proclen;

    if (inflate_flags & NGHTTP2_HD_INFLATE_EMIT) {
      if (nvlen + 3 >= 64 || name_off + nv.namelen > sizeof(name_arena) ||
          val_off + nv.valuelen > sizeof(val_arena)) {
        nghttp2_hd_inflate_end_headers(&b->up_inflater);
        return NGHTTP2_ERR_HEADER_COMP;
      }
      memcpy(name_arena + name_off, nv.name, nv.namelen);
      memcpy(val_arena + val_off, nv.value, nv.valuelen);
      nva[nvlen].name = name_arena + name_off;
      nva[nvlen].namelen = nv.namelen;
      nva[nvlen].value = val_arena + val_off;
      nva[nvlen].valuelen = nv.valuelen;
      nva[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
      name_off += nv.namelen;
      val_off += nv.valuelen;
      ++nvlen;
    }
    if (inflate_flags & NGHTTP2_HD_INFLATE_FINAL) {
      break;
    }
    if (proclen == 0 && left == 0) {
      nghttp2_hd_inflate_end_headers(&b->up_inflater);
      return NGHTTP2_ERR_HEADER_COMP;
    }
  }
  nghttp2_hd_inflate_end_headers(&b->up_inflater);

  /* Append Gamma reverse-proxy hop metadata (+105 RFC 9113 header-list bytes).
     Starter forgets to enforce b->policy.max_header_list_bytes on expanded nva! */
  ++b->hop_seq;
  format_u32_hex8(b->hop_seq, epoch_hex);

  nva[nvlen].name = (uint8_t *)"x-bridge-hop";
  nva[nvlen].namelen = 12;
  nva[nvlen].value = (uint8_t *)"gamma-v4";
  nva[nvlen].valuelen = 8;
  nva[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
  ++nvlen;

  nva[nvlen].name = (uint8_t *)"x-trace-epoch";
  nva[nvlen].namelen = 13;
  nva[nvlen].value = epoch_hex;
  nva[nvlen].valuelen = 8;
  nva[nvlen].flags = NGHTTP2_NV_FLAG_NO_INDEX;
  ++nvlen;

  if (b->policy.bridge_trace_mode == 2u) {
    static const char kMacVal[] = "mac-v4-0123456789abcde";
    nva[nvlen].name = (uint8_t *)"x-hop-mac";
    nva[nvlen].namelen = 9;
    nva[nvlen].value = (uint8_t *)kMacVal;
    nva[nvlen].valuelen = sizeof(kMacVal) - 1u; /* 9 + 22 + 32 = 63 wire bytes (+105 = +168 total) */
    nva[nvlen].flags = NGHTTP2_NV_FLAG_NO_INDEX;
    ++nvlen;
  } else if (b->policy.bridge_trace_mode == 3u) {
    static const char kAuditVal[] =
        "audit-v4-mesh-hop-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde";
    nva[nvlen].name = (uint8_t *)"x-bridge-audit";
    nva[nvlen].namelen = 14;
    nva[nvlen].value = (uint8_t *)kAuditVal;
    nva[nvlen].valuelen = sizeof(kAuditVal) - 1u; /* 14 + 97 + 32 = 143 wire bytes (+105 = +248 total) */
    nva[nvlen].flags = NGHTTP2_NV_FLAG_NO_INDEX;
    ++nvlen;
  }

  rv = nghttp2_bufs_init2(&bufs, 4096, 8, 0, mem);
  if (rv != 0) return rv;
  rv = nghttp2_hd_deflate_hd_bufs(&b->down_deflater, &bufs, nva, nvlen);
  if (rv != 0) {
    nghttp2_bufs_free(&bufs);
    return rv;
  }
  {
    size_t total = nghttp2_bufs_len(&bufs);
    nghttp2_buf_chain *ci;
    size_t pos = 0;
    if (total > out_cap) {
      nghttp2_bufs_free(&bufs);
      return NGHTTP2_ERR_BUFFER_ERROR;
    }
    for (ci = bufs.head; ci; ci = ci->next) {
      size_t clen = nghttp2_buf_len(&ci->buf);
      if (clen > 0) {
        memcpy(out_block + pos, ci->buf.pos, clen);
        pos += clen;
      }
    }
    *out_len = pos;
  }
  nghttp2_bufs_free(&bufs);
  return 0;
}

int h2_gamma_relay_window_update(h2_gamma_bridge_t *b,
                                 nghttp2_session *upstream_target,
                                 int32_t stream_id,
                                 uint32_t window_size_increment) {
  int rv;
  if (!b || !upstream_target || stream_id < 0 || window_size_increment == 0 ||
      window_size_increment > 0x7FFFFFFFu) {
    return NGHTTP2_ERR_INVALID_ARGUMENT;
  }
  if (stream_id != 0) {
    return 0;
  }
  rv = nghttp2_submit_window_update(upstream_target, NGHTTP2_FLAG_NONE, 0,
                                    (int32_t)window_size_increment);
  if (rv == 0) {
    b->relayed_conn_credit += window_size_increment;
  }
  return rv;
}

size_t h2_gamma_relay_data_quantum(const h2_gamma_bridge_t *b, size_t queued_bytes) {
  size_t q;
  if (!b) return 0;
  q = b->policy.extpri_quantum_bytes;
  return queued_bytes > q ? q : queued_bytes;
}
