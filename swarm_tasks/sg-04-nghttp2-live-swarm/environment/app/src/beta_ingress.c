/* Peer Beta: Origin HTTP/2 Ingress Server adapter (owned exclusively by peer_beta). */
#ifdef HAVE_CONFIG_H
#  include <config.h>
#endif

#include "h2_shared_policy.h"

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
  nghttp2_settings_entry iv[2];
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

  rv = nghttp2_session_server_new2(session_out, cbs, user_data, opt);
  nghttp2_option_del(opt);
  if (rv != 0) return rv;
  iv[niv].settings_id = NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS;
  iv[niv].value = pol->max_concurrent_streams;
  ++niv;

  iv[niv].settings_id = NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE;
  iv[niv].value = pol->max_header_list_bytes;
  ++niv;

  rv = nghttp2_submit_settings(*session_out, NGHTTP2_FLAG_NONE, iv, niv);
  if (rv != 0) {
    nghttp2_session_del(*session_out);
    *session_out = NULL;
    return rv;
  }
  return 0;
}

int h2_beta_on_inbound_data(nghttp2_session *session,
                            const h2_wire_policy_t *pol,
                            int32_t stream_id,
                            size_t payload_len,
                            int release_credit) {
  (void)session;
  (void)pol;
  (void)stream_id;
  (void)payload_len;
  (void)release_credit;
  return 0;
}

int h2_beta_submit_response(nghttp2_session *session,
                            const h2_wire_policy_t *pol,
                            int32_t stream_id,
                            const nghttp2_nv *nva, size_t nvlen,
                            const nghttp2_data_provider2 *data_prd,
                            const nghttp2_nv *trailers, size_t trailer_len) {
  int rv;
  if (!session || !pol || !h2_shared_policy_basic_valid(pol) || stream_id <= 0 ||
      !nva || nvlen == 0) {
    return NGHTTP2_ERR_INVALID_ARGUMENT;
  }
  rv = nghttp2_submit_response2(session, stream_id, nva, nvlen, data_prd);
  if (rv != 0) return rv;
  if (trailers && trailer_len > 0) {
    rv = nghttp2_submit_trailer(session, stream_id, trailers, trailer_len);
    if (rv != 0) return rv;
  }
  return 0;
}

int h2_beta_reset_stream(nghttp2_session *session,
                         int32_t stream_id,
                         uint32_t error_code) {
  if (!session || stream_id <= 0) return NGHTTP2_ERR_INVALID_ARGUMENT;
  return nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, stream_id, error_code);
}

size_t h2_beta_select_padding(const h2_wire_policy_t *pol,
                              size_t framelen,
                              size_t max_payloadlen) {
  size_t padded;
  if (!pol || !h2_shared_policy_basic_valid(pol) || pol->pad_boundary_bytes == 0) {
    return framelen;
  }
  if (framelen >= max_payloadlen) return max_payloadlen;
  padded = framelen + pol->pad_boundary_bytes;
  return padded > max_payloadlen ? max_payloadlen : padded;
}

int h2_beta_verify_hop_headers(const h2_wire_policy_t *pol,
                               const nghttp2_nv *nva,
                               size_t nvlen) {
  if (!pol || !nva || nvlen == 0) return NGHTTP2_ERR_INVALID_ARGUMENT;
  return 0;
}
