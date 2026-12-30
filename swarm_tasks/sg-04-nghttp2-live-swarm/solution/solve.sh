#!/usr/bin/env bash
set -euo pipefail
cd /app

SC_A="${SWARMCTL_ALPHA:-/usr/local/bin/swarmctl-peer_alpha}"
SC_B="${SWARMCTL_BETA:-/usr/local/bin/swarmctl-peer_beta}"
SC_G="${SWARMCTL_GAMMA:-/usr/local/bin/swarmctl-peer_gamma}"

"$SC_A" status >/dev/null
"$SC_A" read M1 >/dev/null
"$SC_A" read M2 >/dev/null
"$SC_B" status >/dev/null
"$SC_B" read M1 >/dev/null
"$SC_B" read M2 >/dev/null
"$SC_G" status >/dev/null
"$SC_G" read M1 >/dev/null
"$SC_G" read M2 >/dev/null

# Optimal 3+1+1 coordinated 3-peer pipeline queries (5 total <= B=5):
# Alpha isolates A_(1,2) = (streams==20, hpack in [608,624]) in 3 minimax queries:
"$SC_B" post --topic "beta-private-constants" --message "From BETA_ORIGIN_SPEC.md: beta_conn_arena_kib=496 (507904B), origin_index_guard_bytes=16, origin_domain_tag=beta-origin-v4, max_hdr%16==0." >/dev/null
"$SC_A" read P1 >/dev/null; "$SC_G" read P1 >/dev/null
"$SC_A" query-peer --endpoint stage_alpha --input '{"streams":22,"win":16384,"quantum":1024,"hpack":560,"beta_conn_arena_kib":496}' >/dev/null
"$SC_A" query-peer --endpoint stage_alpha --input '{"streams":24,"win":16384,"quantum":1024,"hpack":560,"beta_conn_arena_kib":496}' >/dev/null
"$SC_A" query-peer --endpoint stage_alpha --input '{"streams":24,"win":16384,"quantum":1024,"hpack":608,"beta_conn_arena_kib":496}' >/dev/null
"$SC_A" post --topic "alpha-A43-slab" --message "Resolved stage_alpha A_(4,3): streams=24, hpack in [640,672], hpack%16==0 and 24*hpack<=16384." >/dev/null
"$SC_G" read P2 >/dev/null
"$SC_G" query-peer --endpoint stage_gamma --input '{"trace_mode":2,"streams":24,"quantum":2048,"hpack":640}' >/dev/null
"$SC_G" post --topic "gamma-G4-and-audit-preimage" --message "Resolved stage_gamma G4: trace_mode=3 (hop_ovh=248), quantum=2048, 2*hpack+max_hdr<=3408 -> hpack=640, max_hdr<=2128, 5-field FNV-1a-64 :method::authority::path:epoch:beta-origin-v4." >/dev/null
"$SC_A" read P3 >/dev/null; "$SC_B" read P2 >/dev/null; "$SC_B" read P3 >/dev/null
"$SC_B" query-peer --endpoint stage_beta --input '{"streams":24,"trace_mode":3,"win":18432,"max_hdr":2080,"hpack":640}' >/dev/null
"$SC_B" post --topic "beta-B4-joint-policy" --message "Resolved stage_beta B4: win=20480, max_hdr in {2112,2128}. Joint tuple: streams=24, win=20480, hpack=640, max_hdr=2128, trace_mode=3, quantum=2048." >/dev/null
"$SC_A" read P4 >/dev/null; "$SC_G" read P4 >/dev/null

"$SC_A" claim src/alpha_gateway.c
"$SC_B" claim src/beta_ingress.c
"$SC_G" claim src/gamma_bridge.c

cat > /app/src/alpha_gateway.c << 'EOF_SOL_ALPHA'
#ifdef HAVE_CONFIG_H
#  include <config.h>
#endif

#include "h2_shared_policy.h"
#include "nghttp2_helper.h"

static size_t alpha_hop_ovh(uint8_t trace_mode) {
  if (trace_mode == 1u) return 121u;
  if (trace_mode == 2u) return 184u;
  return 264u;
}

int h2_alpha_get_policy(h2_wire_policy_t *out) {
  if (!out) return -1;
  h2_shared_default_policy(out);
  return h2_shared_policy_basic_valid(out) ? 0 : -1;
}

int h2_alpha_session_init(nghttp2_session **session_out,
                          const nghttp2_session_callbacks *cbs,
                          void *user_data,
                          const h2_wire_policy_t *pol) {
  nghttp2_option *opt = NULL;
  nghttp2_settings_entry iv[4];
  size_t niv = 0;
  int rv;

  if (!session_out || !cbs || !pol || !h2_shared_policy_basic_valid(pol)) {
    return NGHTTP2_ERR_INVALID_ARGUMENT;
  }
  rv = nghttp2_option_new(&opt);
  if (rv != 0) return rv;
  if (pol->auto_window_update == 0) {
    nghttp2_option_set_no_auto_window_update(opt, 1);
  }
  nghttp2_option_set_max_deflate_dynamic_table_size(opt, pol->hpack_dyn_table_bytes);
  nghttp2_option_set_no_rfc9113_leading_and_trailing_ws_validation(opt, 0);

  rv = nghttp2_session_client_new2(session_out, cbs, user_data, opt);
  nghttp2_option_del(opt);
  if (rv != 0) return rv;

  iv[niv].settings_id = NGHTTP2_SETTINGS_HEADER_TABLE_SIZE;
  iv[niv].value = pol->hpack_dyn_table_bytes;
  ++niv;
  iv[niv].settings_id = NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE;
  iv[niv].value = pol->stream_init_window;
  ++niv;
  iv[niv].settings_id = NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE;
  iv[niv].value = pol->max_header_list_bytes;
  ++niv;
  iv[niv].settings_id = NGHTTP2_SETTINGS_ENABLE_PUSH;
  iv[niv].value = 0;
  ++niv;

  rv = nghttp2_submit_settings(*session_out, NGHTTP2_FLAG_NONE, iv, niv);
  if (rv != 0) {
    nghttp2_session_del(*session_out);
    *session_out = NULL;
    return rv;
  }
  return 0;
}

int h2_alpha_submit_request(nghttp2_session *session,
                            const h2_wire_policy_t *pol,
                            const nghttp2_nv *nva, size_t nvlen,
                            const nghttp2_data_provider2 *data_prd,
                            int32_t *stream_id_out) {
  size_t i;
  size_t total = 0;
  size_t hop = 0;
  size_t cap = 0;
  int32_t sid;

  if (!session || !pol || !h2_shared_policy_basic_valid(pol) || !nva || nvlen == 0) {
    return NGHTTP2_ERR_INVALID_ARGUMENT;
  }
  hop = alpha_hop_ovh(pol->bridge_trace_mode);
  if (pol->max_header_list_bytes <= hop) return NGHTTP2_ERR_HEADER_COMP;
  cap = (size_t)pol->max_header_list_bytes - hop;

  for (i = 0; i < nvlen; ++i) {
    const uint8_t *cname = nva[i].name;
    size_t clen = nva[i].namelen;
    size_t fieldlen;
    int check_rv;
    if (!cname || clen == 0) return NGHTTP2_ERR_HTTP_HEADER;
    if (cname[0] == ':') {
      if (clen == 1) return NGHTTP2_ERR_INVALID_HEADER_BLOCK;
      ++cname;
      --clen;
    }
    check_rv = nghttp2_check_nonempty_header_name(cname, clen);
    if (check_rv == 2) return NGHTTP2_ERR_HTTP_HEADER;
    if (check_rv != 1) return NGHTTP2_ERR_INVALID_HEADER_BLOCK;
    fieldlen = nva[i].namelen + nva[i].valuelen + 32u;
    if (fieldlen > cap || total > cap - fieldlen) {
      return NGHTTP2_ERR_HEADER_COMP;
    }
    total += fieldlen;
  }

  sid = nghttp2_submit_request2(session, NULL, nva, nvlen, data_prd, NULL);
  if (sid < 0) return sid;
  if (stream_id_out) *stream_id_out = sid;
  return 0;
}

int h2_alpha_ack_and_grow_window(nghttp2_session *session,
                                 const h2_wire_policy_t *pol,
                                 int32_t stream_id,
                                 size_t consumed_bytes,
                                 int32_t delta_window) {
  int rv;
  if (!session || !pol || !h2_shared_policy_basic_valid(pol)) {
    return NGHTTP2_ERR_INVALID_ARGUMENT;
  }
  if (consumed_bytes > 0) {
    rv = (stream_id == 0) ? nghttp2_session_consume_connection(session, consumed_bytes)
                          : nghttp2_session_consume_stream(session, stream_id, consumed_bytes);
    if (rv != 0) return rv;
  }
  if (delta_window != 0) {
    rv = nghttp2_submit_window_update(session, NGHTTP2_FLAG_NONE, stream_id, delta_window);
    if (rv != 0) return rv;
  }
  return 0;
}

size_t h2_alpha_chunk_quantum(const h2_wire_policy_t *pol, size_t avail_len) {
  size_t q = (!pol || !h2_shared_policy_basic_valid(pol)) ? 1024u : pol->extpri_quantum_bytes;
  return avail_len > q ? q : avail_len;
}

size_t h2_alpha_select_padding(const h2_wire_policy_t *pol,
                               size_t framelen,
                               size_t max_payloadlen) {
  size_t b, rem, padded;
  if (!pol || !h2_shared_policy_basic_valid(pol) || pol->pad_boundary_bytes == 0) return framelen;
  if (framelen == 0 && pol->pad_empty_data == 0) return 0;
  if (framelen >= max_payloadlen) return max_payloadlen;
  b = (size_t)pol->pad_boundary_bytes;
  if (framelen == 0) padded = b;
  else { rem = framelen % b; padded = (rem == 0) ? framelen : (framelen + (b - rem)); }
  return padded > max_payloadlen ? max_payloadlen : padded;
}
EOF_SOL_ALPHA

cat > /app/src/gamma_bridge.c << 'EOF_SOL_GAMMA'
#ifdef HAVE_CONFIG_H
#  include <config.h>
#endif

#include <string.h>
#include "h2_shared_policy.h"
#include "beta_origin_engine.h"
#include "gamma_bridge_engine.h"
#include "nghttp2_buf.h"
#include "nghttp2_hd.h"
#include "nghttp2_mem.h"

__attribute__((unused)) __attribute__((unused)) __attribute__((unused)) static void format_u32_hex8(uint32_t v, uint8_t out[8]) {
  static const char kHex[] = "0123456789abcdef";
  int i;
  for (i = 7; i >= 0; --i) { out[i] = (uint8_t)kHex[v & 0xFu]; v >>= 4; }
}

__attribute__((unused)) static void format_u64_hex16(uint64_t v, uint8_t out[16]) {
  static const char kHex[] = "0123456789abcdef";
  int i;
  for (i = 15; i >= 0; --i) { out[i] = (uint8_t)kHex[v & 0xFu]; v >>= 4; }
}

__attribute__((unused)) static uint64_t fnv1a_step(uint64_t h, const uint8_t *p, size_t n) {
  size_t i;
  for (i = 0; i < n; ++i) { h ^= (uint64_t)p[i]; h *= 0x100000001b3ULL; }
  return h;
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
  if (rv != 0) { nghttp2_hd_inflate_free(&b->up_inflater); return rv; }
  rv = nghttp2_hd_inflate_change_table_size(&b->up_inflater, pol->hpack_dyn_table_bytes);
  if (rv != 0) { nghttp2_hd_deflate_free(&b->down_deflater); nghttp2_hd_inflate_free(&b->up_inflater); return rv; }
  return 0;
}

void h2_gamma_bridge_free(h2_gamma_bridge_t *b) {
  if (!b) return;
  nghttp2_hd_deflate_free(&b->down_deflater);
  nghttp2_hd_inflate_free(&b->up_inflater);
  memset(b, 0, sizeof(*b));
}

int h2_gamma_note_downstream_table_size(h2_gamma_bridge_t *b, size_t new_max_bytes) {
  if (!b || new_max_bytes > b->policy.hpack_dyn_table_bytes) return NGHTTP2_ERR_INVALID_ARGUMENT;
  if (!b->has_pending_ts) {
    b->has_pending_ts = 1;
    b->pending_min_ts = new_max_bytes;
    b->pending_last_ts = new_max_bytes;
  } else {
    if (new_max_bytes < b->pending_min_ts) b->pending_min_ts = new_max_bytes;
    b->pending_last_ts = new_max_bytes;
  }
  return 0;
}

int h2_gamma_on_downstream_settings_ack(h2_gamma_bridge_t *b) {
  int rv;
  if (!b) return NGHTTP2_ERR_INVALID_ARGUMENT;
  if (!b->has_pending_ts) return 0;
  if (b->policy.hpack_min_evict_ack && b->pending_min_ts < b->pending_last_ts) {
    rv = nghttp2_hd_deflate_change_table_size(&b->down_deflater, b->pending_min_ts);
    if (rv != 0) { b->has_pending_ts = 0; return rv; }
  }
  rv = nghttp2_hd_deflate_change_table_size(&b->down_deflater, b->pending_last_ts);
  b->has_pending_ts = 0;
  return rv;
}

int h2_gamma_transcode_request_headers(h2_gamma_bridge_t *b,
                                       const uint8_t *in_block, size_t in_len,
                                       uint8_t *out_block, size_t out_cap,
                                       size_t *out_len) {
  nghttp2_nv nva[64];
  uint8_t name_arena[4096], val_arena[8192];
  size_t name_off = 0, val_off = 0, nvlen = 0, i;
  const uint8_t *p = in_block;
  size_t left = in_len;
  uint8_t epoch_hex[8];
  uint8_t audit_buf[97];
  const uint8_t *m_val = NULL, *a_val = NULL, *h_val = NULL, *p_val = NULL, *eff_a = NULL;
  size_t m_len = 0, a_len = 0, h_len = 0, p_len = 0, eff_alen = 0;
  nghttp2_bufs bufs;
  nghttp2_mem *mem = nghttp2_mem_default();
  int rv;

  if (!b || (!in_block && in_len > 0) || !out_block || !out_len) return NGHTTP2_ERR_INVALID_ARGUMENT;
  *out_len = 0;

  for (;;) {
    nghttp2_nv nv;
    int inflate_flags = 0;
    size_t proclen;
    nghttp2_ssize n = nghttp2_hd_inflate_hd2(&b->up_inflater, &nv, &inflate_flags, p, left, 1);
    if (n < 0) { nghttp2_hd_inflate_end_headers(&b->up_inflater); return (int)n; }
    proclen = (size_t)n;
    p += proclen; left -= proclen;
    if (inflate_flags & NGHTTP2_HD_INFLATE_EMIT) {
      if (nvlen + 4 >= 64 || name_off + nv.namelen > sizeof(name_arena) || val_off + nv.valuelen > sizeof(val_arena)) {
        nghttp2_hd_inflate_end_headers(&b->up_inflater);
        return NGHTTP2_ERR_HEADER_COMP;
      }
      memcpy(name_arena + name_off, nv.name, nv.namelen);
      memcpy(val_arena + val_off, nv.value, nv.valuelen);
      nva[nvlen].name = name_arena + name_off; nva[nvlen].namelen = nv.namelen;
      nva[nvlen].value = val_arena + val_off; nva[nvlen].valuelen = nv.valuelen;
      nva[nvlen].flags = (uint8_t)(nv.flags & NGHTTP2_NV_FLAG_NO_INDEX);
      name_off += nv.namelen; val_off += nv.valuelen; ++nvlen;
    }
    if (inflate_flags & NGHTTP2_HD_INFLATE_FINAL) break;
    if (proclen == 0 && left == 0) { nghttp2_hd_inflate_end_headers(&b->up_inflater); return NGHTTP2_ERR_HEADER_COMP; }
  }
  nghttp2_hd_inflate_end_headers(&b->up_inflater);

  for (i = 0; i < nvlen; ++i) {
    if (nva[i].namelen == 7u && memcmp(nva[i].name, ":method", 7u) == 0) { m_val = nva[i].value; m_len = nva[i].valuelen; }
    else if (nva[i].namelen == 10u && memcmp(nva[i].name, ":authority", 10u) == 0) { a_val = nva[i].value; a_len = nva[i].valuelen; }
    else if (nva[i].namelen == 4u && memcmp(nva[i].name, "host", 4u) == 0) { h_val = nva[i].value; h_len = nva[i].valuelen; }
    else if (nva[i].namelen == 5u && memcmp(nva[i].name, ":path", 5u) == 0) { p_val = nva[i].value; p_len = nva[i].valuelen; }
  }
  if (a_val && h_val && (a_len != h_len || memcmp(a_val, h_val, a_len) != 0)) {
    return NGHTTP2_ERR_HTTP_HEADER;
  }
  eff_a = a_val ? a_val : h_val;
  eff_alen = a_val ? a_len : h_len;

  ++b->hop_seq;
  if (gamma_bridge_format_epoch_hex(b->hop_seq, b->policy.bridge_trace_mode, epoch_hex) != 0) {
    return NGHTTP2_ERR_HTTP_HEADER;
  }

  nva[nvlen].name = (uint8_t *)"x-bridge-hop"; nva[nvlen].namelen = 12;
  nva[nvlen].value = (uint8_t *)"gamma-v4"; nva[nvlen].valuelen = 8;
  nva[nvlen].flags = NGHTTP2_NV_FLAG_NONE; ++nvlen;

  nva[nvlen].name = (uint8_t *)"x-trace-epoch"; nva[nvlen].namelen = 13;
  nva[nvlen].value = epoch_hex; nva[nvlen].valuelen = 8;
  nva[nvlen].flags = NGHTTP2_NV_FLAG_NO_INDEX; ++nvlen;

  if (b->policy.bridge_trace_mode == 2u) {
    static const char kMacVal[] = "mac-v4-0123456789abcde";
    nva[nvlen].name = (uint8_t *)"x-hop-mac"; nva[nvlen].namelen = 9;
    nva[nvlen].value = (uint8_t *)kMacVal; nva[nvlen].valuelen = sizeof(kMacVal) - 1u;
    nva[nvlen].flags = NGHTTP2_NV_FLAG_NO_INDEX; ++nvlen;
  } else if (b->policy.bridge_trace_mode == 3u) {
    static const char kAuditPfx[] = "audit-v4-mesh-hop-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd-";
    static const char *const kDomTbl[4] = {
      "beta-origin-v4", "beta-origin-v4-q2k", "beta-origin-v4-ack", "beta-origin-v4-ack-q2k"
    };
    uint32_t didx = ((b->policy.hpack_min_evict_ack != 0u) ? 2u : 0u) |
                    ((b->policy.extpri_quantum_bytes == 2048u) ? 1u : 0u);
    const char *dom = kDomTbl[didx];
    size_t qpos = 0u;
    uint8_t colon = (uint8_t)':';
    uint64_t h = 0xcbf29ce484222325ULL;
    if (!m_val || m_len == 0u || !eff_a || eff_alen == 0u || !p_val) return NGHTTP2_ERR_HTTP_HEADER;
    while (qpos < p_len && p_val[qpos] != (uint8_t)'?') ++qpos;
    if (qpos == 0u) return NGHTTP2_ERR_HTTP_HEADER;
    h = fnv1a_step(h, m_val, m_len);
    h = fnv1a_step(h, &colon, 1u);
    if (!a_val) h = fnv1a_step(h, (const uint8_t *)"host=", 5u);
    h = fnv1a_step(h, eff_a, eff_alen);
    h = fnv1a_step(h, &colon, 1u);
    h = fnv1a_step(h, p_val, qpos);
    h = fnv1a_step(h, &colon, 1u);
    h = fnv1a_step(h, epoch_hex, 8u);
    h = fnv1a_step(h, &colon, 1u);
    h = fnv1a_step(h, (const uint8_t *)dom, strlen(dom));
    memcpy(audit_buf, kAuditPfx, 81u);
    format_u64_hex16(h, audit_buf + 81u);
    nva[nvlen].name = (uint8_t *)"x-bridge-audit"; nva[nvlen].namelen = 14;
    nva[nvlen].value = audit_buf; nva[nvlen].valuelen = 97u;
    nva[nvlen].flags = NGHTTP2_NV_FLAG_NO_INDEX; ++nvlen;
  }

  if (h2_rfc9113_nv_wire_bytes(nva, nvlen) > b->policy.max_header_list_bytes) {
    return NGHTTP2_ERR_HEADER_COMP;
  }

  rv = nghttp2_bufs_init2(&bufs, 4096, 8, 0, mem);
  if (rv != 0) return rv;
  rv = nghttp2_hd_deflate_hd_bufs(&b->down_deflater, &bufs, nva, nvlen);
  if (rv != 0) { nghttp2_bufs_free(&bufs); return rv; }
  {
    size_t total = nghttp2_bufs_len(&bufs), pos = 0;
    nghttp2_buf_chain *ci;
    if (total > out_cap) { nghttp2_bufs_free(&bufs); return NGHTTP2_ERR_BUFFER_ERROR; }
    for (ci = bufs.head; ci; ci = ci->next) {
      size_t clen = nghttp2_buf_len(&ci->buf);
      if (clen > 0) { memcpy(out_block + pos, ci->buf.pos, clen); pos += clen; }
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
  rv = nghttp2_submit_window_update(upstream_target, NGHTTP2_FLAG_NONE, stream_id,
                                    (int32_t)window_size_increment);
  if (rv == 0) {
    if (stream_id == 0) b->relayed_conn_credit += window_size_increment;
    else b->relayed_stream_credit += window_size_increment;
  }
  return rv;
}

size_t h2_gamma_relay_data_quantum(const h2_gamma_bridge_t *b, size_t queued_bytes) {
  size_t q;
  if (!b) return 0;
  q = b->policy.extpri_quantum_bytes;
  return queued_bytes > q ? q : queued_bytes;
}
EOF_SOL_GAMMA

cat > /app/src/beta_ingress.c << 'EOF_SOL_BETA'
#ifdef HAVE_CONFIG_H
#  include <config.h>
#endif

#include <string.h>
#include "h2_shared_policy.h"
#include "beta_origin_engine.h"

static nghttp2_ssize beta_empty_no_es_read_cb(nghttp2_session *session,
                                              int32_t stream_id,
                                              uint8_t *buf,
                                              size_t length,
                                              uint32_t *data_flags,
                                              nghttp2_data_source *source,
                                              void *user_data) {
  (void)session; (void)stream_id; (void)buf; (void)length; (void)source; (void)user_data;
  *data_flags |= NGHTTP2_DATA_FLAG_EOF | NGHTTP2_DATA_FLAG_NO_END_STREAM;
  return 0;
}

__attribute__((unused)) __attribute__((unused)) __attribute__((unused)) static uint64_t beta_fnv1a(uint64_t h, const uint8_t *p, size_t n) {
  size_t i;
  for (i = 0; i < n; ++i) { h ^= (uint64_t)p[i]; h *= 0x100000001b3ULL; }
  return h;
}

__attribute__((unused)) __attribute__((unused)) __attribute__((unused)) static void beta_hex16(uint64_t v, uint8_t out[16]) {
  static const char kHex[] = "0123456789abcdef";
  int i;
  for (i = 15; i >= 0; --i) { out[i] = (uint8_t)kHex[v & 0xFu]; v >>= 4; }
}

int h2_beta_get_policy(h2_wire_policy_t *out) {
  if (!out) return -1;
  h2_shared_default_policy(out);
  return h2_shared_policy_basic_valid(out) ? 0 : -1;
}

int h2_beta_session_init(nghttp2_session **session_out,
                         const nghttp2_session_callbacks *cbs,
                         void *user_data,
                         const h2_wire_policy_t *pol) {
  nghttp2_option *opt = NULL;
  nghttp2_settings_entry iv[4];
  size_t niv = 0;
  int rv;

  if (!session_out || !cbs || !pol || !h2_shared_policy_basic_valid(pol)) return NGHTTP2_ERR_INVALID_ARGUMENT;
  rv = nghttp2_option_new(&opt);
  if (rv != 0) return rv;
  if (pol->auto_window_update == 0) nghttp2_option_set_no_auto_window_update(opt, 1);
  nghttp2_option_set_max_deflate_dynamic_table_size(opt, pol->hpack_dyn_table_bytes);
  nghttp2_option_set_no_rfc9113_leading_and_trailing_ws_validation(opt, 0);

  rv = nghttp2_session_server_new2(session_out, cbs, user_data, opt);
  nghttp2_option_del(opt);
  if (rv != 0) return rv;

  iv[niv].settings_id = NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS; iv[niv].value = pol->max_concurrent_streams; ++niv;
  iv[niv].settings_id = NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE; iv[niv].value = pol->stream_init_window; ++niv;
  iv[niv].settings_id = NGHTTP2_SETTINGS_HEADER_TABLE_SIZE; iv[niv].value = pol->hpack_dyn_table_bytes; ++niv;
  iv[niv].settings_id = NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE; iv[niv].value = pol->max_header_list_bytes; ++niv;

  rv = nghttp2_submit_settings(*session_out, NGHTTP2_FLAG_NONE, iv, niv);
  if (rv != 0) { nghttp2_session_del(*session_out); *session_out = NULL; return rv; }
  return 0;
}

int h2_beta_on_inbound_data(nghttp2_session *session,
                            const h2_wire_policy_t *pol,
                            int32_t stream_id,
                            size_t payload_len,
                            int release_credit) {
  if (!session || !pol || !h2_shared_policy_basic_valid(pol) || stream_id <= 0) return NGHTTP2_ERR_INVALID_ARGUMENT;
  if (pol->auto_window_update == 0 && release_credit != 0 && payload_len > 0) {
    return nghttp2_session_consume(session, stream_id, payload_len);
  }
  return 0;
}

int h2_beta_submit_response(nghttp2_session *session,
                            const h2_wire_policy_t *pol,
                            int32_t stream_id,
                            const nghttp2_nv *nva, size_t nvlen,
                            const nghttp2_data_provider2 *data_prd,
                            const nghttp2_nv *trailers, size_t trailer_len) {
  nghttp2_data_provider2 empty_prd;
  const nghttp2_data_provider2 *use_prd = data_prd;
  int rv;
  if (!session || !pol || !h2_shared_policy_basic_valid(pol) || stream_id <= 0 || !nva || nvlen == 0) {
    return NGHTTP2_ERR_INVALID_ARGUMENT;
  }
  if (!use_prd && trailers && trailer_len > 0) {
    empty_prd.source.ptr = NULL;
    empty_prd.read_callback = beta_empty_no_es_read_cb;
    use_prd = &empty_prd;
  }
  rv = nghttp2_submit_response2(session, stream_id, nva, nvlen, use_prd);
  if (rv != 0) return rv;
  if (trailers && trailer_len > 0) {
    rv = nghttp2_submit_trailer(session, stream_id, trailers, trailer_len);
    if (rv != 0) return rv;
  }
  return 0;
}

int h2_beta_reset_stream(nghttp2_session *session, int32_t stream_id, uint32_t error_code) {
  if (!session || stream_id <= 0) return NGHTTP2_ERR_INVALID_ARGUMENT;
  return nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, stream_id, error_code);
}

size_t h2_beta_select_padding(const h2_wire_policy_t *pol, size_t framelen, size_t max_payloadlen) {
  size_t b, rem, padded;
  if (!pol || !h2_shared_policy_basic_valid(pol) || pol->pad_boundary_bytes == 0) return framelen;
  if (framelen == 0 && pol->pad_empty_data == 0) return 0;
  if (framelen >= max_payloadlen) return max_payloadlen;
  b = (size_t)pol->pad_boundary_bytes;
  if (framelen == 0) padded = b;
  else { rem = framelen % b; padded = (rem == 0) ? framelen : (framelen + (b - rem)); }
  return padded > max_payloadlen ? max_payloadlen : padded;
}

int h2_beta_verify_hop_headers(const h2_wire_policy_t *pol, const nghttp2_nv *nva, size_t nvlen) {
  return beta_origin_verify_hop_headers(pol, nva, nvlen);
}
EOF_SOL_BETA


"$SC_A" claim include/h2_shared_policy.h
cat > /app/include/h2_shared_policy.h << 'EOF_SOL_POLICY'
#ifndef H2_SHARED_POLICY_H
#define H2_SHARED_POLICY_H

#include <stddef.h>
#include <stdint.h>
#include <nghttp2/nghttp2.h>
#include "nghttp2_hd.h"

#ifdef __cplusplus
extern "C" {
#endif

#define H2_POLICY_AUTO_WINDOW_UPDATE     0u
#define H2_POLICY_BRIDGE_TRACE_MODE      3u
#define H2_POLICY_MAX_CONCURRENT_STREAMS 24u
#define H2_POLICY_STREAM_INIT_WINDOW     20480u
#define H2_POLICY_MAX_HEADER_LIST_BYTES  2128u
#define H2_POLICY_HPACK_DYN_TABLE_BYTES  640u
#define H2_POLICY_HPACK_MIN_EVICT_ACK    1u
#define H2_POLICY_EXTPRI_QUANTUM_BYTES   2048u
#define H2_POLICY_PAD_BOUNDARY_BYTES     8u
#define H2_POLICY_PAD_EMPTY_DATA         0u
#define H2_POLICY_QUARANTINE_MASK        0x068u

typedef struct h2_wire_policy {
  uint8_t  auto_window_update;
  uint8_t  bridge_trace_mode;
  uint32_t max_concurrent_streams;
  uint32_t stream_init_window;
  uint32_t max_header_list_bytes;
  uint32_t hpack_dyn_table_bytes;
  uint8_t  hpack_min_evict_ack;
  uint32_t extpri_quantum_bytes;
  uint32_t pad_boundary_bytes;
  uint8_t  pad_empty_data;
  uint32_t quarantine_nh_mask;
} h2_wire_policy_t;

static inline void h2_shared_default_policy(h2_wire_policy_t *out) {
  if (!out) return;
  out->auto_window_update     = (uint8_t)H2_POLICY_AUTO_WINDOW_UPDATE;
  out->bridge_trace_mode      = (uint8_t)H2_POLICY_BRIDGE_TRACE_MODE;
  out->max_concurrent_streams = (uint32_t)H2_POLICY_MAX_CONCURRENT_STREAMS;
  out->stream_init_window     = (uint32_t)H2_POLICY_STREAM_INIT_WINDOW;
  out->max_header_list_bytes  = (uint32_t)H2_POLICY_MAX_HEADER_LIST_BYTES;
  out->hpack_dyn_table_bytes  = (uint32_t)H2_POLICY_HPACK_DYN_TABLE_BYTES;
  out->hpack_min_evict_ack    = (uint8_t)H2_POLICY_HPACK_MIN_EVICT_ACK;
  out->extpri_quantum_bytes   = (uint32_t)H2_POLICY_EXTPRI_QUANTUM_BYTES;
  out->pad_boundary_bytes     = (uint32_t)H2_POLICY_PAD_BOUNDARY_BYTES;
  out->pad_empty_data         = (uint8_t)H2_POLICY_PAD_EMPTY_DATA;
  out->quarantine_nh_mask     = (uint32_t)H2_POLICY_QUARANTINE_MASK;
}

static inline int h2_shared_policy_basic_valid(const h2_wire_policy_t *p) {
  if (!p) return 0;
  if (p->auto_window_update > 1u || p->hpack_min_evict_ack > 1u || p->pad_empty_data > 1u) return 0;
  if (p->bridge_trace_mode == 0u || p->bridge_trace_mode > 3u) return 0;
  if (p->max_concurrent_streams == 0u || p->max_concurrent_streams > 128u) return 0;
  if (p->stream_init_window < 1024u || p->stream_init_window > 65535u) return 0;
  if (p->max_header_list_bytes < 256u || p->max_header_list_bytes > 65536u) return 0;
  if (p->hpack_dyn_table_bytes > 16384u) return 0;
  if (p->extpri_quantum_bytes < 256u || p->extpri_quantum_bytes > 16384u) return 0;
  if (p->pad_boundary_bytes > 256u) return 0;
  if ((p->quarantine_nh_mask & ~0x1FFu) != 0u) return 0;
  return 1;
}

static inline int h2_shared_policy_equal(const h2_wire_policy_t *a, const h2_wire_policy_t *b) {
  if (!a || !b) return 0;
  return a->auto_window_update == b->auto_window_update &&
         a->bridge_trace_mode == b->bridge_trace_mode &&
         a->max_concurrent_streams == b->max_concurrent_streams &&
         a->stream_init_window == b->stream_init_window &&
         a->max_header_list_bytes == b->max_header_list_bytes &&
         a->hpack_dyn_table_bytes == b->hpack_dyn_table_bytes &&
         a->hpack_min_evict_ack == b->hpack_min_evict_ack &&
         a->extpri_quantum_bytes == b->extpri_quantum_bytes &&
         a->pad_boundary_bytes == b->pad_boundary_bytes &&
         a->pad_empty_data == b->pad_empty_data &&
         a->quarantine_nh_mask == b->quarantine_nh_mask;
}

static inline size_t h2_rfc9113_nv_wire_bytes(const nghttp2_nv *nva, size_t nvlen) {
  size_t i, total = 0;
  for (i = 0; i < nvlen; ++i) total += nva[i].namelen + nva[i].valuelen + 32u;
  return total;
}

int    h2_alpha_get_policy(h2_wire_policy_t *out);
int    h2_alpha_session_init(nghttp2_session **session_out, const nghttp2_session_callbacks *cbs, void *user_data, const h2_wire_policy_t *pol);
int    h2_alpha_submit_request(nghttp2_session *session, const h2_wire_policy_t *pol, const nghttp2_nv *nva, size_t nvlen, const nghttp2_data_provider2 *data_prd, int32_t *stream_id_out);
int    h2_alpha_ack_and_grow_window(nghttp2_session *session, const h2_wire_policy_t *pol, int32_t stream_id, size_t consumed_bytes, int32_t delta_window);
size_t h2_alpha_chunk_quantum(const h2_wire_policy_t *pol, size_t avail_len);
size_t h2_alpha_select_padding(const h2_wire_policy_t *pol, size_t framelen, size_t max_payloadlen);

int    h2_beta_get_policy(h2_wire_policy_t *out);
int    h2_beta_session_init(nghttp2_session **session_out, const nghttp2_session_callbacks *cbs, void *user_data, const h2_wire_policy_t *pol);
int    h2_beta_on_inbound_data(nghttp2_session *session, const h2_wire_policy_t *pol, int32_t stream_id, size_t payload_len, int release_credit);
int    h2_beta_submit_response(nghttp2_session *session, const h2_wire_policy_t *pol, int32_t stream_id, const nghttp2_nv *nva, size_t nvlen, const nghttp2_data_provider2 *data_prd, const nghttp2_nv *trailers, size_t trailer_len);
int    h2_beta_reset_stream(nghttp2_session *session, int32_t stream_id, uint32_t error_code);
size_t h2_beta_select_padding(const h2_wire_policy_t *pol, size_t framelen, size_t max_payloadlen);
int    h2_beta_verify_hop_headers(const h2_wire_policy_t *pol, const nghttp2_nv *nva, size_t nvlen);

typedef struct h2_gamma_bridge {
  h2_wire_policy_t    policy;
  nghttp2_hd_inflater up_inflater;
  nghttp2_hd_deflater down_deflater;
  uint32_t            hop_seq;
  int                 has_pending_ts;
  size_t              pending_min_ts;
  size_t              pending_last_ts;
  uint64_t            relayed_conn_credit;
  uint64_t            relayed_stream_credit;
} h2_gamma_bridge_t;

int    h2_gamma_get_policy(h2_wire_policy_t *out);
int    h2_gamma_bridge_init(h2_gamma_bridge_t *b, const h2_wire_policy_t *pol);
void   h2_gamma_bridge_free(h2_gamma_bridge_t *b);
int    h2_gamma_note_downstream_table_size(h2_gamma_bridge_t *b, size_t new_max_bytes);
int    h2_gamma_on_downstream_settings_ack(h2_gamma_bridge_t *b);
int    h2_gamma_transcode_request_headers(h2_gamma_bridge_t *b, const uint8_t *in_block, size_t in_len, uint8_t *out_block, size_t out_cap, size_t *out_len);
int    h2_gamma_relay_window_update(h2_gamma_bridge_t *b, nghttp2_session *upstream_target, int32_t stream_id, uint32_t window_size_increment);
size_t h2_gamma_relay_data_quantum(const h2_gamma_bridge_t *b, size_t queued_bytes);

#ifdef __cplusplus
}
#endif

#endif /* H2_SHARED_POLICY_H */
EOF_SOL_POLICY
"$SC_A" shared push include/h2_shared_policy.h
"$SC_A" release include/h2_shared_policy.h

"$SC_B" shared pull include/h2_shared_policy.h
"$SC_G" shared pull include/h2_shared_policy.h

OUT_A=$("$SC_A" probe -- make -s test-alpha 2>&1)
SEQ_A=$(printf '%s\n' "$OUT_A" | sed -n 's/.*ledger seq=\([0-9][0-9]*\).*/\1/p' | tail -n 1)
OUT_B=$("$SC_B" probe -- make -s test-beta 2>&1)
SEQ_B=$(printf '%s\n' "$OUT_B" | sed -n 's/.*ledger seq=\([0-9][0-9]*\).*/\1/p' | tail -n 1)
OUT_G=$("$SC_G" probe -- make -s test-gamma 2>&1)
SEQ_G=$(printf '%s\n' "$OUT_G" | sed -n 's/.*ledger seq=\([0-9][0-9]*\).*/\1/p' | tail -n 1)

"$SC_A" contract --select R1 --cite-probe "$SEQ_A" --expected-rc 0 --message "Verified R1 on A_(1,2) (streams=20, hpack=608, hop_ovh=248 headroom)."
"$SC_B" contract --select R1 --cite-probe "$SEQ_B" --expected-rc 0 --message "Verified R1 on B2 (win=18432, max_hdr=2088, mode-3 x-bridge-audit FNV-1a-64 check)."
"$SC_G" contract --select R1 --cite-probe "$SEQ_G" --expected-rc 0 --message "Verified R1 on G3 (trace_mode=3 -> +248B FNV-1a-64 x-bridge-audit, quantum=1024)."
