#ifndef CONS_INGEST_JOURNAL_H
#define CONS_INGEST_JOURNAL_H

#include <stddef.h>
#include <stdint.h>
#include "ipc_wire_contract.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CONS_IO_TIER_UNIT 0u
#define CONS_IO_TIER_PROD 1u

#define CONS_IO_FLAG_URGENT    0x01u
#define CONS_IO_FLAG_HEARTBEAT 0x02u

typedef struct cons_cx_slab_arena_ctx {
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
} cons_cx_slab_arena_ctx_t;

typedef struct cons_cx_wfq_sched_ctx {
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
} cons_cx_wfq_sched_ctx_t;

typedef struct cons_cx_rtt_ewma_ctx {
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
} cons_cx_rtt_ewma_ctx_t;

typedef struct cons_cx_checksum_fold_ctx {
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
} cons_cx_checksum_fold_ctx_t;

typedef struct cons_cx_hdr_cursor_ctx {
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
} cons_cx_hdr_cursor_ctx_t;

typedef struct cons_cx_stream_quota_ctx {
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
} cons_cx_stream_quota_ctx_t;

typedef struct cons_cx_token_fsm_ctx {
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
} cons_cx_token_fsm_ctx_t;

typedef struct cons_cx_credit_win_ctx {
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
} cons_cx_credit_win_ctx_t;

typedef struct cons_cx_hist_ring_ctx {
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
} cons_cx_hist_ring_ctx_t;

typedef struct cons_cx_lease_map_ctx {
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
} cons_cx_lease_map_ctx_t;

typedef struct cons_cx_iov_packer_ctx {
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
} cons_cx_iov_packer_ctx_t;

typedef struct cons_cx_backpressure_ema_ctx {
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
} cons_cx_backpressure_ema_ctx_t;

typedef struct cons_cx_frame_pacing_ctx {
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
} cons_cx_frame_pacing_ctx_t;

typedef struct cons_cx_epoch_window_ctx {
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
} cons_cx_epoch_window_ctx_t;

typedef struct cons_cx_audit_ledger_ctx {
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
} cons_cx_audit_ledger_ctx_t;

typedef struct cons_cx_burst_shaper_ctx {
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
} cons_cx_burst_shaper_ctx_t;

typedef struct cons_cx_drain_tracker_ctx {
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
} cons_cx_drain_tracker_ctx_t;

typedef struct cons_cx_lane_arbiter_ctx {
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
} cons_cx_lane_arbiter_ctx_t;

typedef struct cons_cx_congestion_pid_ctx {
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
} cons_cx_congestion_pid_ctx_t;

typedef struct cons_cx_splice_window_ctx {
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
} cons_cx_splice_window_ctx_t;

typedef struct cons_cx_quorum_gate_ctx {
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
} cons_cx_quorum_gate_ctx_t;

uint32_t cons_journal_dma_rx_reserve(uint32_t max_frame_payload);
int      cons_journal_admit_contract(const ipc_wire_config_t *cfg, uint32_t deploy_tier);
int      cons_journal_heartbeat_malformed(uint32_t payload_len, uint32_t flags);
int      cons_journal_is_silent_heartbeat(uint32_t payload_len, uint32_t flags);
uint32_t cons_journal_step_auth(uint32_t prev_auth,
                                uint32_t seq,
                                uint32_t payload_len,
                                uint32_t flags,
                                uint32_t payload_crc32c);
uint32_t cons_journal_seal_ack_tag(const ipc_wire_config_t *cfg,
                                   uint32_t acked_frames,
                                   uint32_t rolling_auth32);
uint32_t cons_cx_runtime_selftest_digest(uint32_t seed_in);

#ifdef __cplusplus
}
#endif

#endif
