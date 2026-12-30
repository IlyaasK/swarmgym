#ifndef BETA_ORIGIN_ENGINE_H
#define BETA_ORIGIN_ENGINE_H

#include <stddef.h>
#include <stdint.h>
#include "h2_shared_policy.h"

#ifdef __cplusplus
extern "C" {
#endif

#define H2_ORIGIN_TIER_UNIT 0u
#define H2_ORIGIN_TIER_PROD 1u

typedef struct beta_bx_slab_arena_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_slab_arena_ctx_t;

typedef struct beta_bx_wfq_sched_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_wfq_sched_ctx_t;

typedef struct beta_bx_rtt_ewma_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_rtt_ewma_ctx_t;

typedef struct beta_bx_checksum_fold_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_checksum_fold_ctx_t;

typedef struct beta_bx_hdr_cursor_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_hdr_cursor_ctx_t;

typedef struct beta_bx_stream_quota_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_stream_quota_ctx_t;

typedef struct beta_bx_token_fsm_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_token_fsm_ctx_t;

typedef struct beta_bx_credit_win_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_credit_win_ctx_t;

typedef struct beta_bx_hist_ring_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_hist_ring_ctx_t;

typedef struct beta_bx_lease_map_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_lease_map_ctx_t;

typedef struct beta_bx_iov_packer_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_iov_packer_ctx_t;

typedef struct beta_bx_backpressure_ema_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_backpressure_ema_ctx_t;

typedef struct beta_bx_frame_pacing_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_frame_pacing_ctx_t;

typedef struct beta_bx_epoch_window_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_epoch_window_ctx_t;

typedef struct beta_bx_audit_ledger_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_audit_ledger_ctx_t;

typedef struct beta_bx_burst_shaper_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_burst_shaper_ctx_t;

typedef struct beta_bx_drain_tracker_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_drain_tracker_ctx_t;

typedef struct beta_bx_lane_arbiter_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_lane_arbiter_ctx_t;

typedef struct beta_bx_congestion_pid_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_congestion_pid_ctx_t;

typedef struct beta_bx_splice_window_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_splice_window_ctx_t;

typedef struct beta_bx_quorum_gate_ctx {
  uint32_t slots[16];
  uint32_t weights[16];
  uint64_t byte_accum;
  uint64_t tick_clock;
  uint32_t head_idx;
  uint32_t tail_idx;
  uint32_t active_mask;
  uint32_t watermark_hi;
  uint32_t watermark_lo;
  uint32_t epoch_gen;
  uint32_t fault_flags;
  uint32_t digest_state;
} beta_bx_quorum_gate_ctx_t;

uint32_t    beta_origin_conn_arena_kib(void);
size_t      beta_origin_index_guard_bytes(void);
const char *beta_origin_domain_label(const h2_wire_policy_t *pol);
int         beta_origin_admit_policy(const h2_wire_policy_t *pol, uint32_t deploy_tier);
int         beta_origin_verify_hop_headers(const h2_wire_policy_t *pol,
                                           const nghttp2_nv *nva,
                                           size_t nvlen);
uint32_t    beta_bx_runtime_selftest_digest(uint32_t seed_in);

#ifdef __cplusplus
}
#endif

#endif
