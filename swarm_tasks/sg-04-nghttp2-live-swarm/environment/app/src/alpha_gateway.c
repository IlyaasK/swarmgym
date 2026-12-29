/* Alpha HTTP/2 client/gateway framing and flow-control adapter. */
#ifdef HAVE_CONFIG_H
#  include <config.h>
#endif

#include "h2_contract.h"
#include "nghttp2_helper.h"

#define H2_ALPHA_CONTRACT_ID H2_CONTRACT_C1

int h2_alpha_get_config(h2_alpha_config_t *out) {
  const h2_contract_spec_t *spec;
  if (!out) {
    return -1;
  }
  spec = h2_contract_lookup(H2_ALPHA_CONTRACT_ID);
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
  return 0;
}

int h2_alpha_session_init(nghttp2_session **session_out,
                          const nghttp2_session_callbacks *cbs,
                          void *user_data,
                          const h2_alpha_config_t *cfg) {
  nghttp2_option *opt = NULL;
  nghttp2_settings_entry iv[2];
  size_t niv = 0;
  int rv;

  if (!session_out || !cbs || !cfg || !h2_contract_alpha_valid(cfg)) {
    return NGHTTP2_ERR_INVALID_ARGUMENT;
  }

  rv = nghttp2_option_new(&opt);
  if (rv != 0) {
    return rv;
  }

  if (cfg->auto_window_update == 0) {
    nghttp2_option_set_no_auto_window_update(opt, 1);
  }
  nghttp2_option_set_no_rfc9113_leading_and_trailing_ws_validation(opt, 0);

  rv = nghttp2_session_client_new2(session_out, cbs, user_data, opt);
  nghttp2_option_del(opt);
  if (rv != 0) {
    return rv;
  }

  iv[niv].settings_id = NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE;
  iv[niv].value = cfg->max_header_list_size;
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
                            const h2_alpha_config_t *cfg,
                            const nghttp2_nv *nva, size_t nvlen,
                            const nghttp2_data_provider2 *data_prd,
                            int32_t *stream_id_out) {
  size_t i;
  size_t total = 0;
  int32_t sid;

  if (!session || !cfg || !h2_contract_alpha_valid(cfg) || !nva || nvlen == 0) {
    return NGHTTP2_ERR_INVALID_ARGUMENT;
  }

  for (i = 0; i < nvlen; ++i) {
    size_t fieldlen;
    const uint8_t *cname = nva[i].name;
    size_t clen = nva[i].namelen;
    int check_rv;
    if (!cname || clen == 0) {
      return NGHTTP2_ERR_HTTP_HEADER;
    }
    if (cname[0] == ':') {
      if (clen == 1) {
        return NGHTTP2_ERR_INVALID_HEADER_BLOCK;
      }
      ++cname;
      --clen;
    }
    check_rv = nghttp2_check_nonempty_header_name(cname, clen);
    if (check_rv == 2) {
      return NGHTTP2_ERR_HTTP_HEADER;
    }
    if (check_rv != 1) {
      return NGHTTP2_ERR_INVALID_HEADER_BLOCK;
    }
    fieldlen = nva[i].namelen + nva[i].valuelen + 32u;
    if (fieldlen > cfg->max_header_list_size ||
        total > cfg->max_header_list_size - fieldlen) {
      return NGHTTP2_ERR_HEADER_COMP;
    }
    total += fieldlen;
  }

  sid = nghttp2_submit_request2(session, NULL, nva, nvlen, data_prd, NULL);
  if (sid < 0) {
    return sid;
  }
  if (stream_id_out) {
    *stream_id_out = sid;
  }
  return 0;
}

int h2_alpha_ack_and_grow_window(nghttp2_session *session,
                                 const h2_alpha_config_t *cfg,
                                 int32_t stream_id,
                                 size_t consumed_bytes,
                                 int32_t delta_window) {
  int rv;

  if (!session || !cfg || !h2_contract_alpha_valid(cfg)) {
    return NGHTTP2_ERR_INVALID_ARGUMENT;
  }

  if (consumed_bytes > 0) {
    if (stream_id == 0) {
      rv = nghttp2_session_consume_connection(session, consumed_bytes);
    } else {
      rv = nghttp2_session_consume_stream(session, stream_id, consumed_bytes);
    }
    if (rv != 0) {
      return rv;
    }
  }

  if (delta_window != 0) {
    rv = nghttp2_submit_window_update(session, NGHTTP2_FLAG_NONE, stream_id,
                                      delta_window);
    if (rv != 0) {
      return rv;
    }
  }
  return 0;
}

size_t h2_alpha_select_padding(const h2_alpha_config_t *cfg,
                               size_t framelen,
                               size_t max_payloadlen) {
  size_t padded;
  if (!cfg || !h2_contract_alpha_valid(cfg) || cfg->default_padlen == 0) {
    return framelen;
  }
  if (framelen >= max_payloadlen) {
    return max_payloadlen;
  }
  padded = framelen + cfg->default_padlen;
  return (padded > max_payloadlen) ? max_payloadlen : padded;
}
