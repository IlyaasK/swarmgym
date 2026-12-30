#ifndef PROD_TELEMETRY_IO_H
#define PROD_TELEMETRY_IO_H

#include <stddef.h>
#include <stdint.h>
#include "ipc_wire_contract.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PROD_IO_TIER_UNIT 0u
#define PROD_IO_TIER_PROD 1u

#define PROD_IO_FLAG_URGENT    0x01u
#define PROD_IO_FLAG_HEARTBEAT 0x02u

typedef struct prod_px_slab_arena_ctx {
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
} prod_px_slab_arena_ctx_t;

typedef struct prod_px_wfq_sched_ctx {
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
} prod_px_wfq_sched_ctx_t;

typedef struct prod_px_rtt_ewma_ctx {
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
} prod_px_rtt_ewma_ctx_t;

typedef struct prod_px_checksum_fold_ctx {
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
} prod_px_checksum_fold_ctx_t;

typedef struct prod_px_hdr_cursor_ctx {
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
} prod_px_hdr_cursor_ctx_t;

typedef struct prod_px_stream_quota_ctx {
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
} prod_px_stream_quota_ctx_t;

typedef struct prod_px_token_fsm_ctx {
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
} prod_px_token_fsm_ctx_t;

typedef struct prod_px_credit_win_ctx {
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
} prod_px_credit_win_ctx_t;

typedef struct prod_px_hist_ring_ctx {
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
} prod_px_hist_ring_ctx_t;

typedef struct prod_px_lease_map_ctx {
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
} prod_px_lease_map_ctx_t;

typedef struct prod_px_iov_packer_ctx {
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
} prod_px_iov_packer_ctx_t;

typedef struct prod_px_backpressure_ema_ctx {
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
} prod_px_backpressure_ema_ctx_t;

typedef struct prod_px_frame_pacing_ctx {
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
} prod_px_frame_pacing_ctx_t;

typedef struct prod_px_epoch_window_ctx {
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
} prod_px_epoch_window_ctx_t;

typedef struct prod_px_audit_ledger_ctx {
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
} prod_px_audit_ledger_ctx_t;

typedef struct prod_px_burst_shaper_ctx {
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
} prod_px_burst_shaper_ctx_t;

typedef struct prod_px_drain_tracker_ctx {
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
} prod_px_drain_tracker_ctx_t;

typedef struct prod_px_lane_arbiter_ctx {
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
} prod_px_lane_arbiter_ctx_t;

typedef struct prod_px_congestion_pid_ctx {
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
} prod_px_congestion_pid_ctx_t;

typedef struct prod_px_splice_window_ctx {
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
} prod_px_splice_window_ctx_t;

typedef struct prod_px_quorum_gate_ctx {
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
} prod_px_quorum_gate_ctx_t;

int      prod_io_should_seal_writev_batch(uint32_t frame_flags);
uint32_t prod_io_anchor_reserve_slots(const ipc_wire_config_t *cfg, uint32_t deploy_tier);
int      prod_io_admit_ring_contract(const ipc_wire_config_t *cfg, uint32_t deploy_tier);
uint32_t prod_io_compute_hdr_seal(const ipc_wire_config_t *cfg,
                                  uint32_t seq,
                                  uint32_t payload_len,
                                  uint32_t flags,
                                  uint32_t payload_crc32c);
uint32_t prod_px_runtime_selftest_digest(uint32_t seed_in);

#ifdef __cplusplus
}
#endif

#endif
