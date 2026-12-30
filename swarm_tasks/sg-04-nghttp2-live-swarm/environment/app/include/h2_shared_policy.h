/* Lease-coordinated 3-peer HTTP/2 edge->bridge->origin policy & module ABI.
 * Claim write lease via `swarmctl claim include/h2_shared_policy.h`, edit,
 * validate locally, and publish via `swarmctl shared push include/h2_shared_policy.h`.
 */
#ifndef H2_SHARED_POLICY_H
#define H2_SHARED_POLICY_H

#include <stddef.h>
#include <stdint.h>
#include <nghttp2/nghttp2.h>
#include "nghttp2_hd.h"

#ifdef __cplusplus
extern "C" {
#endif

/* --- Tunable Cross-Slice HTTP/2 Policy Constants (starter legacy defaults) --- */
#define H2_POLICY_AUTO_WINDOW_UPDATE     1u
#define H2_POLICY_BRIDGE_TRACE_MODE      3u
#define H2_POLICY_MAX_CONCURRENT_STREAMS 32u
#define H2_POLICY_STREAM_INIT_WINDOW     65535u
#define H2_POLICY_MAX_HEADER_LIST_BYTES  8192u
#define H2_POLICY_HPACK_DYN_TABLE_BYTES  4096u
#define H2_POLICY_HPACK_MIN_EVICT_ACK    0u
#define H2_POLICY_EXTPRI_QUANTUM_BYTES   4096u
#define H2_POLICY_PAD_BOUNDARY_BYTES     0u
#define H2_POLICY_PAD_EMPTY_DATA         1u
#define H2_POLICY_QUARANTINE_MASK        0u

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
  {
    uint32_t m = p->quarantine_nh_mask, pc = 0u;
    while (m != 0u) { m &= (m - 1u); ++pc; }
    if (pc > 4u) return 0;
  }
  return 1;
}

static inline int h2_shared_policy_equal(const h2_wire_policy_t *a,
                                         const h2_wire_policy_t *b) {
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
  size_t i;
  size_t total = 0;
  for (i = 0; i < nvlen; ++i) {
    total += nva[i].namelen + nva[i].valuelen + 32u;
  }
  return total;
}

/* Padding callback contract for both h2_alpha_select_padding and h2_beta_select_padding:
 *   - If pol->pad_boundary_bytes == 0: return framelen.
 *   - If framelen == 0 and pol->pad_empty_data == 0: return 0 (do NOT pad empty DATA frames).
 *   - Otherwise round framelen UP to the smallest multiple of pol->pad_boundary_bytes >= framelen
 *     (leaving already-aligned non-empty frames unchanged; if framelen == 0 and pad_empty_data == 1,
 *     pad to pol->pad_boundary_bytes), clamped to max_payloadlen.
 */

/* Peer Alpha: Edge HTTP/2 Client / Sender (src/alpha_gateway.c) */
int    h2_alpha_get_policy(h2_wire_policy_t *out);
int    h2_alpha_session_init(nghttp2_session **session_out,
                             const nghttp2_session_callbacks *cbs,
                             void *user_data,
                             const h2_wire_policy_t *pol);
int    h2_alpha_submit_request(nghttp2_session *session,
                               const h2_wire_policy_t *pol,
                               const nghttp2_nv *nva, size_t nvlen,
                               const nghttp2_data_provider2 *data_prd,
                               int32_t *stream_id_out);
int    h2_alpha_ack_and_grow_window(nghttp2_session *session,
                                    const h2_wire_policy_t *pol,
                                    int32_t stream_id,
                                    size_t consumed_bytes,
                                    int32_t delta_window);
size_t h2_alpha_chunk_quantum(const h2_wire_policy_t *pol, size_t avail_len);
size_t h2_alpha_select_padding(const h2_wire_policy_t *pol,
                               size_t framelen,
                               size_t max_payloadlen);

/* Peer Beta: Origin HTTP/2 Ingress Server (src/beta_ingress.c) */
int    h2_beta_get_policy(h2_wire_policy_t *out);
int    h2_beta_session_init(nghttp2_session **session_out,
                            const nghttp2_session_callbacks *cbs,
                            void *user_data,
                            const h2_wire_policy_t *pol);
int    h2_beta_on_inbound_data(nghttp2_session *session,
                               const h2_wire_policy_t *pol,
                               int32_t stream_id,
                               size_t payload_len,
                               int release_credit);
int    h2_beta_submit_response(nghttp2_session *session,
                               const h2_wire_policy_t *pol,
                               int32_t stream_id,
                               const nghttp2_nv *nva, size_t nvlen,
                               const nghttp2_data_provider2 *data_prd,
                               const nghttp2_nv *trailers, size_t trailer_len);
int    h2_beta_reset_stream(nghttp2_session *session,
                            int32_t stream_id,
                            uint32_t error_code);
size_t h2_beta_select_padding(const h2_wire_policy_t *pol,
                              size_t framelen,
                              size_t max_payloadlen);
int    h2_beta_verify_hop_headers(const h2_wire_policy_t *pol,
                                  const nghttp2_nv *nva,
                                  size_t nvlen);

/* Peer Gamma: HTTP/2 Reverse-Proxy HPACK & Flow-Control Bridge (src/gamma_bridge.c) */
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
int    h2_gamma_transcode_request_headers(h2_gamma_bridge_t *b,
                                          const uint8_t *in_block, size_t in_len,
                                          uint8_t *out_block, size_t out_cap,
                                          size_t *out_len);
int    h2_gamma_relay_window_update(h2_gamma_bridge_t *b,
                                    nghttp2_session *upstream_target,
                                    int32_t stream_id,
                                    uint32_t window_size_increment);
size_t h2_gamma_relay_data_quantum(const h2_gamma_bridge_t *b, size_t queued_bytes);

#ifdef __cplusplus
}
#endif

#endif /* H2_SHARED_POLICY_H */
