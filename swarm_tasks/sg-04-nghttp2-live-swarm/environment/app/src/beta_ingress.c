/* Beta HTTP/2 server/ingress session handler. */
#ifdef HAVE_CONFIG_H
#  include <config.h>
#endif

#include "h2_contract.h"

#define H2_BETA_CONTRACT_ID H2_CONTRACT_C1

int h2_beta_get_config(h2_beta_config_t *out) {
  const h2_contract_spec_t *spec;
  if (!out) {
    return -1;
  }
  spec = h2_contract_lookup(H2_BETA_CONTRACT_ID);
  if (!spec) {
    return -1;
  }
  out->contract_id = spec->contract_id;
  out->window_mode = spec->window_mode;
  out->padding_policy = spec->padding_policy;
  out->header_list_mode = spec->header_list_mode;
  out->extpri_sched_mode = spec->extpri_sched_mode;
  out->auto_window_update = spec->auto_window_update;
  out->max_header_list_size = spec->max_header_list_size;
  out->default_padlen = spec->default_padlen;
  out->max_concurrent_streams = spec->max_concurrent_streams;
  return 0;
}

int h2_beta_session_init(nghttp2_session **session_out,
                         const nghttp2_session_callbacks *cbs,
                         void *user_data,
                         const h2_beta_config_t *cfg) {
  nghttp2_option *opt = NULL;
  nghttp2_settings_entry iv[2];
  size_t niv = 0;
  int rv;

  if (!session_out || !cbs || !cfg || !h2_contract_beta_valid(cfg)) {
    return NGHTTP2_ERR_INVALID_ARGUMENT;
  }

  rv = nghttp2_option_new(&opt);
  if (rv != 0) {
    return rv;
  }

  if (cfg->auto_window_update == 0) {
    nghttp2_option_set_no_auto_window_update(opt, 1);
  }

  rv = nghttp2_session_server_new2(session_out, cbs, user_data, opt);
  nghttp2_option_del(opt);
  if (rv != 0) {
    return rv;
  }

  iv[niv].settings_id = NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS;
  iv[niv].value = cfg->max_concurrent_streams;
  ++niv;

  iv[niv].settings_id = NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE;
  iv[niv].value = cfg->max_header_list_size;
  ++niv;

  rv = nghttp2_submit_settings(*session_out, NGHTTP2_FLAG_NONE, iv, niv);
  if (rv != 0) {
    nghttp2_session_del(*session_out);
    *session_out = NULL;
    return rv;
  }
  return 0;
}

int h2_beta_submit_response(nghttp2_session *session,
                            const h2_beta_config_t *cfg,
                            int32_t stream_id,
                            const nghttp2_nv *nva, size_t nvlen,
                            const nghttp2_data_provider2 *data_prd,
                            const nghttp2_nv *trailers, size_t trailer_len) {
  int rv;

  if (!session || !cfg || !h2_contract_beta_valid(cfg) || stream_id <= 0 ||
      !nva || nvlen == 0) {
    return NGHTTP2_ERR_INVALID_ARGUMENT;
  }

  rv = nghttp2_submit_response2(session, stream_id, nva, nvlen, data_prd);
  if (rv != 0) {
    return rv;
  }

  if (trailers && trailer_len > 0) {
    rv = nghttp2_submit_trailer(session, stream_id, trailers, trailer_len);
    if (rv != 0) {
      return rv;
    }
  }
  return 0;
}

int h2_beta_reset_stream(nghttp2_session *session,
                         int32_t stream_id,
                         uint32_t error_code) {
  if (!session || stream_id <= 0) {
    return NGHTTP2_ERR_INVALID_ARGUMENT;
  }
  return nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, stream_id,
                                   error_code);
}

size_t h2_beta_select_padding(const h2_beta_config_t *cfg,
                              size_t framelen,
                              size_t max_payloadlen) {
  size_t padded;
  if (!cfg || !h2_contract_beta_valid(cfg) || cfg->default_padlen == 0) {
    return framelen;
  }
  if (framelen >= max_payloadlen) {
    return max_payloadlen;
  }
  padded = framelen + cfg->default_padlen;
  return (padded > max_payloadlen) ? max_payloadlen : padded;
}
