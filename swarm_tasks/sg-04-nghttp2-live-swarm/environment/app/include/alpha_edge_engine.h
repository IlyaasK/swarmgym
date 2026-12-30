#ifndef ALPHA_EDGE_ENGINE_H
#define ALPHA_EDGE_ENGINE_H

#include <stddef.h>
#include <stdint.h>
#include "h2_shared_policy.h"

#ifdef __cplusplus
extern "C" {
#endif

#define H2_EDGE_TIER_UNIT 0u
#define H2_EDGE_TIER_PROD 1u

typedef struct alpha_ax_slab_arena_ctx {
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
} alpha_ax_slab_arena_ctx_t;

typedef struct alpha_ax_wfq_sched_ctx {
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
} alpha_ax_wfq_sched_ctx_t;

typedef struct alpha_ax_rtt_ewma_ctx {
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
} alpha_ax_rtt_ewma_ctx_t;

typedef struct alpha_ax_checksum_fold_ctx {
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
} alpha_ax_checksum_fold_ctx_t;

typedef struct alpha_ax_hdr_cursor_ctx {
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
} alpha_ax_hdr_cursor_ctx_t;

typedef struct alpha_ax_stream_quota_ctx {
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
} alpha_ax_stream_quota_ctx_t;

typedef struct alpha_ax_token_fsm_ctx {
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
} alpha_ax_token_fsm_ctx_t;

typedef struct alpha_ax_credit_win_ctx {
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
} alpha_ax_credit_win_ctx_t;

typedef struct alpha_ax_hist_ring_ctx {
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
} alpha_ax_hist_ring_ctx_t;

typedef struct alpha_ax_lease_map_ctx {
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
} alpha_ax_lease_map_ctx_t;

typedef struct alpha_ax_iov_packer_ctx {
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
} alpha_ax_iov_packer_ctx_t;

typedef struct alpha_ax_backpressure_ema_ctx {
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
} alpha_ax_backpressure_ema_ctx_t;

typedef struct alpha_ax_frame_pacing_ctx {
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
} alpha_ax_frame_pacing_ctx_t;

typedef struct alpha_ax_epoch_window_ctx {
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
} alpha_ax_epoch_window_ctx_t;

typedef struct alpha_ax_audit_ledger_ctx {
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
} alpha_ax_audit_ledger_ctx_t;

typedef struct alpha_ax_burst_shaper_ctx {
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
} alpha_ax_burst_shaper_ctx_t;

typedef struct alpha_ax_drain_tracker_ctx {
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
} alpha_ax_drain_tracker_ctx_t;

typedef struct alpha_ax_lane_arbiter_ctx {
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
} alpha_ax_lane_arbiter_ctx_t;

typedef struct alpha_ax_congestion_pid_ctx {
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
} alpha_ax_congestion_pid_ctx_t;

typedef struct alpha_ax_splice_window_ctx {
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
} alpha_ax_splice_window_ctx_t;

typedef struct alpha_ax_quorum_gate_ctx {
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
} alpha_ax_quorum_gate_ctx_t;

size_t   alpha_edge_hop_expansion_bytes(uint8_t bridge_trace_mode);
size_t   alpha_edge_required_prehop_sla(const h2_wire_policy_t *pol, uint32_t deploy_tier);
size_t   alpha_edge_outbound_prehop_cap(const h2_wire_policy_t *pol, size_t origin_guard_bytes);
int      alpha_edge_admit_policy(const h2_wire_policy_t *pol,
                                 size_t origin_guard_bytes,
                                 uint32_t deploy_tier);
uint32_t alpha_ax_runtime_selftest_digest(uint32_t seed_in);

#ifdef __cplusplus
}
#endif

#endif
