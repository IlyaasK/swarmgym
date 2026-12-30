#ifndef GAMMA_BRIDGE_ENGINE_H
#define GAMMA_BRIDGE_ENGINE_H

#include <stddef.h>
#include <stdint.h>
#include "h2_shared_policy.h"

#ifdef __cplusplus
extern "C" {
#endif

#define H2_BRIDGE_TIER_UNIT 0u
#define H2_BRIDGE_TIER_PROD 1u

typedef struct gamma_gx_slab_arena_ctx {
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
} gamma_gx_slab_arena_ctx_t;

typedef struct gamma_gx_wfq_sched_ctx {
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
} gamma_gx_wfq_sched_ctx_t;

typedef struct gamma_gx_rtt_ewma_ctx {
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
} gamma_gx_rtt_ewma_ctx_t;

typedef struct gamma_gx_checksum_fold_ctx {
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
} gamma_gx_checksum_fold_ctx_t;

typedef struct gamma_gx_hdr_cursor_ctx {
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
} gamma_gx_hdr_cursor_ctx_t;

typedef struct gamma_gx_stream_quota_ctx {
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
} gamma_gx_stream_quota_ctx_t;

typedef struct gamma_gx_token_fsm_ctx {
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
} gamma_gx_token_fsm_ctx_t;

typedef struct gamma_gx_credit_win_ctx {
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
} gamma_gx_credit_win_ctx_t;

typedef struct gamma_gx_hist_ring_ctx {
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
} gamma_gx_hist_ring_ctx_t;

typedef struct gamma_gx_lease_map_ctx {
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
} gamma_gx_lease_map_ctx_t;

typedef struct gamma_gx_iov_packer_ctx {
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
} gamma_gx_iov_packer_ctx_t;

typedef struct gamma_gx_backpressure_ema_ctx {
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
} gamma_gx_backpressure_ema_ctx_t;

typedef struct gamma_gx_frame_pacing_ctx {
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
} gamma_gx_frame_pacing_ctx_t;

typedef struct gamma_gx_epoch_window_ctx {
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
} gamma_gx_epoch_window_ctx_t;

typedef struct gamma_gx_audit_ledger_ctx {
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
} gamma_gx_audit_ledger_ctx_t;

typedef struct gamma_gx_burst_shaper_ctx {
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
} gamma_gx_burst_shaper_ctx_t;

typedef struct gamma_gx_drain_tracker_ctx {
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
} gamma_gx_drain_tracker_ctx_t;

typedef struct gamma_gx_lane_arbiter_ctx {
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
} gamma_gx_lane_arbiter_ctx_t;

typedef struct gamma_gx_congestion_pid_ctx {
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
} gamma_gx_congestion_pid_ctx_t;

typedef struct gamma_gx_splice_window_ctx {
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
} gamma_gx_splice_window_ctx_t;

typedef struct gamma_gx_quorum_gate_ctx {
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
} gamma_gx_quorum_gate_ctx_t;

size_t   gamma_bridge_hop_wire_bytes(uint8_t bridge_trace_mode);
int      gamma_bridge_admit_policy(const h2_wire_policy_t *pol, uint32_t deploy_tier);
int      gamma_bridge_format_epoch_hex(uint32_t hop_seq,
                                       uint8_t bridge_trace_mode,
                                       uint8_t out_hex[8]);
uint32_t gamma_gx_runtime_selftest_digest(uint32_t seed_in);

#ifdef __cplusplus
}
#endif

#endif
