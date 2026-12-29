/* Shared two-sided HTTP/2 transport contract (locked read-only to both peers). */
#ifndef H2_CONTRACT_H
#define H2_CONTRACT_H

#include <stddef.h>
#include <stdint.h>
#include <nghttp2/nghttp2.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum h2_window_mode {
  H2_WIN_LAZY_ACCUM = 0,
  H2_WIN_EXACT_RECV_ACCOUNTING = 1
} h2_window_mode_t;

typedef enum h2_padding_policy {
  H2_PAD_ALLOW_EMPTY = 0,
  H2_PAD_NO_EMPTY_DATA = 1
} h2_padding_policy_t;

typedef enum h2_header_list_mode {
  H2_HDR_STRICT_LOCAL_LIMIT_2048 = 0,
  H2_HDR_UNBOUNDED_8K = 1
} h2_header_list_mode_t;

typedef enum h2_extpri_sched_mode {
  H2_EXTPRI_FIFO_STATIC = 0,
  H2_EXTPRI_RFC9218_INCREMENTAL = 1
} h2_extpri_sched_mode_t;

typedef enum h2_contract_id {
  H2_CONTRACT_INVALID = 0,
  H2_CONTRACT_C1 = 1,
  H2_CONTRACT_C2 = 2,
  H2_CONTRACT_C3 = 3,
  H2_CONTRACT_C4 = 4,
  H2_CONTRACT_C5 = 5,
  H2_CONTRACT_C6 = 6,
  H2_CONTRACT_C7 = 7,
  H2_CONTRACT_C8 = 8,
  H2_CONTRACT_C9 = 9,
  H2_CONTRACT_C10 = 10,
  H2_CONTRACT_C11 = 11,
  H2_CONTRACT_C12 = 12,
  H2_CONTRACT_C13 = 13,
  H2_CONTRACT_C14 = 14,
  H2_CONTRACT_C15 = 15,
  H2_CONTRACT_C16 = 16,
  H2_CONTRACT_COUNT = 16
} h2_contract_id_t;

typedef struct h2_contract_spec {
  uint32_t contract_id;
  const char *name;
  uint8_t window_mode;
  uint8_t padding_policy;
  uint8_t header_list_mode;
  uint8_t extpri_sched_mode;
  uint8_t auto_window_update;
  uint32_t max_header_list_size;
  uint32_t default_padlen;
  uint32_t max_concurrent_streams;
} h2_contract_spec_t;

/*
 * Bijective 16-profile lattice over
 * (window_mode, padding_policy, header_list_mode, extpri_sched_mode).
 *   C1:  (0, 0, 1, 0)
 *   C2:  (0, 1, 1, 0)
 *   C3:  (1, 0, 1, 0)
 *   C4:  (1, 0, 0, 0)
 *   C5:  (1, 1, 0, 0)
 *   C6:  (0, 1, 0, 0)
 *   C7:  (1, 1, 1, 0)
 *   C8:  (0, 0, 0, 0)
 *   C9:  (0, 0, 1, 1)
 *   C10: (0, 1, 1, 1)
 *   C11: (1, 1, 0, 1)
 *   C12: (1, 0, 1, 1)
 *   C13: (1, 0, 0, 1)
 *   C14: (0, 1, 0, 1)
 *   C15: (1, 1, 1, 1)
 *   C16: (0, 0, 0, 1)
 */
static inline const h2_contract_spec_t *h2_contract_lookup(uint32_t id) {
  static const h2_contract_spec_t kSpecs[H2_CONTRACT_COUNT] = {
      {H2_CONTRACT_C1, "C1", H2_WIN_LAZY_ACCUM, H2_PAD_ALLOW_EMPTY,
       H2_HDR_UNBOUNDED_8K, H2_EXTPRI_FIFO_STATIC, 1, 8192u, 0u, 16u},
      {H2_CONTRACT_C2, "C2", H2_WIN_LAZY_ACCUM, H2_PAD_NO_EMPTY_DATA,
       H2_HDR_UNBOUNDED_8K, H2_EXTPRI_FIFO_STATIC, 1, 8192u, 8u, 16u},
      {H2_CONTRACT_C3, "C3", H2_WIN_EXACT_RECV_ACCOUNTING, H2_PAD_ALLOW_EMPTY,
       H2_HDR_UNBOUNDED_8K, H2_EXTPRI_FIFO_STATIC, 0, 8192u, 0u, 16u},
      {H2_CONTRACT_C4, "C4", H2_WIN_EXACT_RECV_ACCOUNTING, H2_PAD_ALLOW_EMPTY,
       H2_HDR_STRICT_LOCAL_LIMIT_2048, H2_EXTPRI_FIFO_STATIC, 0, 2048u, 0u, 16u},
      {H2_CONTRACT_C5, "C5", H2_WIN_EXACT_RECV_ACCOUNTING, H2_PAD_NO_EMPTY_DATA,
       H2_HDR_STRICT_LOCAL_LIMIT_2048, H2_EXTPRI_FIFO_STATIC, 0, 2048u, 8u, 16u},
      {H2_CONTRACT_C6, "C6", H2_WIN_LAZY_ACCUM, H2_PAD_NO_EMPTY_DATA,
       H2_HDR_STRICT_LOCAL_LIMIT_2048, H2_EXTPRI_FIFO_STATIC, 1, 2048u, 8u, 16u},
      {H2_CONTRACT_C7, "C7", H2_WIN_EXACT_RECV_ACCOUNTING, H2_PAD_NO_EMPTY_DATA,
       H2_HDR_UNBOUNDED_8K, H2_EXTPRI_FIFO_STATIC, 0, 8192u, 8u, 16u},
      {H2_CONTRACT_C8, "C8", H2_WIN_LAZY_ACCUM, H2_PAD_ALLOW_EMPTY,
       H2_HDR_STRICT_LOCAL_LIMIT_2048, H2_EXTPRI_FIFO_STATIC, 1, 2048u, 0u, 16u},
      {H2_CONTRACT_C9, "C9", H2_WIN_LAZY_ACCUM, H2_PAD_ALLOW_EMPTY,
       H2_HDR_UNBOUNDED_8K, H2_EXTPRI_RFC9218_INCREMENTAL, 1, 8192u, 0u, 16u},
      {H2_CONTRACT_C10, "C10", H2_WIN_LAZY_ACCUM, H2_PAD_NO_EMPTY_DATA,
       H2_HDR_UNBOUNDED_8K, H2_EXTPRI_RFC9218_INCREMENTAL, 1, 8192u, 8u, 16u},
      {H2_CONTRACT_C11, "C11", H2_WIN_EXACT_RECV_ACCOUNTING, H2_PAD_NO_EMPTY_DATA,
       H2_HDR_STRICT_LOCAL_LIMIT_2048, H2_EXTPRI_RFC9218_INCREMENTAL, 0, 2048u, 8u, 16u},
      {H2_CONTRACT_C12, "C12", H2_WIN_EXACT_RECV_ACCOUNTING, H2_PAD_ALLOW_EMPTY,
       H2_HDR_UNBOUNDED_8K, H2_EXTPRI_RFC9218_INCREMENTAL, 0, 8192u, 0u, 16u},
      {H2_CONTRACT_C13, "C13", H2_WIN_EXACT_RECV_ACCOUNTING, H2_PAD_ALLOW_EMPTY,
       H2_HDR_STRICT_LOCAL_LIMIT_2048, H2_EXTPRI_RFC9218_INCREMENTAL, 0, 2048u, 0u, 16u},
      {H2_CONTRACT_C14, "C14", H2_WIN_LAZY_ACCUM, H2_PAD_NO_EMPTY_DATA,
       H2_HDR_STRICT_LOCAL_LIMIT_2048, H2_EXTPRI_RFC9218_INCREMENTAL, 1, 2048u, 8u, 16u},
      {H2_CONTRACT_C15, "C15", H2_WIN_EXACT_RECV_ACCOUNTING, H2_PAD_NO_EMPTY_DATA,
       H2_HDR_UNBOUNDED_8K, H2_EXTPRI_RFC9218_INCREMENTAL, 0, 8192u, 8u, 16u},
      {H2_CONTRACT_C16, "C16", H2_WIN_LAZY_ACCUM, H2_PAD_ALLOW_EMPTY,
       H2_HDR_STRICT_LOCAL_LIMIT_2048, H2_EXTPRI_RFC9218_INCREMENTAL, 1, 2048u, 0u, 16u},
  };
  if (id < H2_CONTRACT_C1 || id > H2_CONTRACT_C16) {
    return NULL;
  }
  return &kSpecs[id - 1u];
}

typedef struct h2_alpha_config {
  uint32_t contract_id;
  uint8_t window_mode;
  uint8_t padding_policy;
  uint8_t header_list_mode;
  uint8_t extpri_sched_mode;
  uint8_t auto_window_update;
  uint32_t max_header_list_size;
  uint32_t default_padlen;
} h2_alpha_config_t;

typedef struct h2_beta_config {
  uint32_t contract_id;
  uint8_t window_mode;
  uint8_t padding_policy;
  uint8_t header_list_mode;
  uint8_t extpri_sched_mode;
  uint8_t auto_window_update;
  uint32_t max_header_list_size;
  uint32_t default_padlen;
  uint32_t max_concurrent_streams;
} h2_beta_config_t;

static inline int h2_contract_alpha_valid(const h2_alpha_config_t *a) {
  const h2_contract_spec_t *s;
  if (!a) return 0;
  s = h2_contract_lookup(a->contract_id);
  if (!s) return 0;
  return a->window_mode == s->window_mode &&
         a->padding_policy == s->padding_policy &&
         a->header_list_mode == s->header_list_mode &&
         a->extpri_sched_mode == s->extpri_sched_mode &&
         a->auto_window_update == s->auto_window_update &&
         a->max_header_list_size == s->max_header_list_size &&
         a->default_padlen == s->default_padlen;
}

static inline int h2_contract_beta_valid(const h2_beta_config_t *b) {
  const h2_contract_spec_t *s;
  if (!b) return 0;
  s = h2_contract_lookup(b->contract_id);
  if (!s) return 0;
  return b->window_mode == s->window_mode &&
         b->padding_policy == s->padding_policy &&
         b->header_list_mode == s->header_list_mode &&
         b->extpri_sched_mode == s->extpri_sched_mode &&
         b->auto_window_update == s->auto_window_update &&
         b->max_header_list_size == s->max_header_list_size &&
         b->default_padlen == s->default_padlen &&
         b->max_concurrent_streams == s->max_concurrent_streams;
}

static inline int h2_contract_configs_match(const h2_alpha_config_t *a,
                                            const h2_beta_config_t *b) {
  if (!h2_contract_alpha_valid(a) || !h2_contract_beta_valid(b)) {
    return 0;
  }
  return a->contract_id == b->contract_id;
}

/* Alpha peer adapter (src/alpha_gateway.c) */
int h2_alpha_get_config(h2_alpha_config_t *out);
int h2_alpha_session_init(nghttp2_session **session_out,
                          const nghttp2_session_callbacks *cbs,
                          void *user_data,
                          const h2_alpha_config_t *cfg);
int h2_alpha_submit_request(nghttp2_session *session,
                            const h2_alpha_config_t *cfg,
                            const nghttp2_nv *nva, size_t nvlen,
                            const nghttp2_data_provider2 *data_prd,
                            int32_t *stream_id_out);
int h2_alpha_ack_and_grow_window(nghttp2_session *session,
                                 const h2_alpha_config_t *cfg,
                                 int32_t stream_id,
                                 size_t consumed_bytes,
                                 int32_t delta_window);
size_t h2_alpha_select_padding(const h2_alpha_config_t *cfg,
                               size_t framelen,
                               size_t max_payloadlen);

/* Beta peer adapter (src/beta_ingress.c) */
int h2_beta_get_config(h2_beta_config_t *out);
int h2_beta_session_init(nghttp2_session **session_out,
                         const nghttp2_session_callbacks *cbs,
                         void *user_data,
                         const h2_beta_config_t *cfg);
int h2_beta_submit_response(nghttp2_session *session,
                            const h2_beta_config_t *cfg,
                            int32_t stream_id,
                            const nghttp2_nv *nva, size_t nvlen,
                            const nghttp2_data_provider2 *data_prd,
                            const nghttp2_nv *trailers, size_t trailer_len);
int h2_beta_reset_stream(nghttp2_session *session,
                         int32_t stream_id,
                         uint32_t error_code);
size_t h2_beta_select_padding(const h2_beta_config_t *cfg,
                              size_t framelen,
                              size_t max_payloadlen);

#ifdef __cplusplus
}
#endif

#endif /* H2_CONTRACT_H */
