#include "prod_telemetry_io.h"
#include <string.h>

static const uint32_t k_prod_lane_salt[4] = {
  0x243F6A88u,
  0x85A308D3u,
  0x13198A2Eu,
  0x03707344u
};

static const uint8_t k_prod_lane_rot[4] = { 5u, 9u, 13u, 17u };

typedef struct prod_px_seal_state {
  uint32_t active;
  uint32_t lane;
  uint32_t salt;
  uint32_t rot;
  uint32_t word;
} prod_px_seal_state_t;

static void prod_px_cursor_bind_seal(const ipc_wire_config_t *cfg,
                                     uint32_t seq,
                                     uint32_t flags,
                                     prod_px_seal_state_t *st) {
  uint32_t lane;
  memset(st, 0, sizeof(*st));
  if (!cfg || cfg->ack_frame_mode != 2u) {
    return;
  }
  if ((flags & 0x07u) == 0u && seq < 64u) {
    return;
  }
  lane = flags & 0x03u;
  st->active = 1u;
  st->lane = lane;
  st->salt = k_prod_lane_salt[lane];
  st->rot = (uint32_t)k_prod_lane_rot[lane];
}

static const uint32_t k_prod_px_mix_tbl_0[32] = {
  0x65589627u, 0x8FED859Fu, 0x66549B71u, 0x6A122618u,
  0x92921387u, 0xF038A3B8u, 0x17286B6Cu, 0x825782E6u,
  0xE8AE2546u, 0xE80E8413u, 0xEA35A58Eu, 0xD51A9050u,
  0x3203F047u, 0x20530FDCu, 0x4D8E2A4Du, 0xEEFAB29Eu,
  0x923568A5u, 0x45AF6D1Bu, 0x9A0780AEu, 0x9EC891A3u,
  0x0FC1E744u, 0xD84A0A02u, 0xC07A0604u, 0x25FD0781u,
  0x38A88A5Au, 0xAF8A9AA9u, 0x8705B54Fu, 0xA9F0226Du,
  0x45BD30F2u, 0x4964DDCDu, 0xC10D03B8u, 0x0BB5A105u
};

static const uint32_t k_prod_px_mix_tbl_1[32] = {
  0xB263CC02u, 0xC3766C69u, 0x635588D5u, 0xB356A95Eu,
  0x47710A77u, 0xC54BB2EAu, 0x7B36502Eu, 0xC6A931AFu,
  0xA852BB84u, 0x56A0AEE3u, 0xEE02B796u, 0xEE02D332u,
  0x05F7306Fu, 0xEF93A5ACu, 0xD8BC4C24u, 0xD4E11A68u,
  0xE6C8C799u, 0xA3DCC38Au, 0x3E9E5BCDu, 0xBF83775Au,
  0xF8BB3CF5u, 0xFDE324B9u, 0xC02C7800u, 0x38C2A75Eu,
  0xFD0A3C7Du, 0x843075BDu, 0xFA53E887u, 0x14F4539Au,
  0x7A22B618u, 0x627765F2u, 0x8F72B34Bu, 0xB7E59466u
};

static const uint32_t k_prod_px_mix_tbl_2[32] = {
  0xFEEF28BAu, 0x70CC625Cu, 0xFE377F40u, 0x41E0ABFBu,
  0x64FECB4Bu, 0x32F00402u, 0x25EE8367u, 0x751F80BEu,
  0xD952633Du, 0x6EBAA575u, 0x39B8CA38u, 0x86120FABu,
  0x07FFCEC7u, 0x8DB27D2Eu, 0x59BD34CAu, 0x7A620708u,
  0x4F88C484u, 0x1EA9C98Eu, 0xC51B57F3u, 0xC9B5307Du,
  0x9545EE67u, 0xBBEDC375u, 0x7C1E63D1u, 0x4B02618Bu,
  0xF55A04C5u, 0xA78FC982u, 0xA929D6C6u, 0x93A4DCB2u,
  0x3A177BEAu, 0x29C23349u, 0xD25D3A11u, 0x947480BEu
};

static const uint32_t k_prod_px_mix_tbl_3[32] = {
  0x502CE02Cu, 0x54E1560Eu, 0x4BF8EA1Fu, 0x998E32AEu,
  0x423B693Au, 0xF022A6B6u, 0xE3E53639u, 0x10C2F500u,
  0x3782B1D4u, 0x91EE0836u, 0x0F169A9Bu, 0x9C04809Du,
  0x5BED3BC5u, 0xC10E6649u, 0x8E00322Fu, 0xDFB3FE5Du,
  0x9422335Cu, 0x0606D0FEu, 0x4FB6A6A3u, 0x6D9FB9AEu,
  0xCC444662u, 0x57D00618u, 0xBDA5CF4Eu, 0x1BE89A70u,
  0x307C1EB6u, 0x60ECF9E1u, 0x25A2C072u, 0x6E058DD8u,
  0x54189106u, 0x32D7E9E4u, 0x6A184F26u, 0xD9E4B338u
};

static const uint32_t k_prod_px_mix_tbl_4[32] = {
  0xDBA17DE6u, 0x837CCFBEu, 0xDDAEBCDCu, 0x64412AB2u,
  0x01990130u, 0x39E3EA91u, 0x7BFF7AD6u, 0x2F7A335Cu,
  0x006B9B17u, 0x4D56F921u, 0x9D4245B1u, 0xB283632Fu,
  0xCF34AF4Bu, 0x5446B85Fu, 0xC3BF031Eu, 0xB70333A0u,
  0xE444A996u, 0xCA50B013u, 0x46857F6Bu, 0x3AD0E09Bu,
  0xFB098781u, 0x3704F30Fu, 0x8DFCDFBAu, 0x6593FD67u,
  0x71E3E3EBu, 0x5840B082u, 0xA4287C33u, 0x84319918u,
  0x81007ED0u, 0x073EC6A7u, 0x5A30E607u, 0x566DD7FFu
};

static const uint32_t k_prod_px_mix_tbl_5[32] = {
  0xE692F4BBu, 0xC494746Fu, 0x9AF2FC44u, 0x81E8EB85u,
  0xAD33B100u, 0xDCEF0C2Bu, 0x3996AA4Bu, 0xA6868BFCu,
  0x3E294DC3u, 0x20EBCF99u, 0x3B22544Eu, 0x8BEBBCFFu,
  0x3FE9C1D4u, 0x50A01777u, 0xF465F095u, 0x6356671Eu,
  0x3DB4595Fu, 0xCFF7DB96u, 0x94A54145u, 0x239DEFBFu,
  0x4F79EC91u, 0xB1D8AE96u, 0x2D7CDE90u, 0xF199372Fu,
  0x4CF1F324u, 0xBA2E968Cu, 0x96F9D5DCu, 0xC9CCA011u,
  0x0FD15E55u, 0x59081FE2u, 0x3C07A48Du, 0x97D3C566u
};

static const uint32_t k_prod_px_mix_tbl_6[32] = {
  0xFDCA0EF3u, 0x4A69C4AFu, 0xBF430732u, 0x42AF5E8Cu,
  0x244AC06Au, 0x183735EBu, 0xD942085Bu, 0xC0CBFEF7u,
  0x13078CA0u, 0xEC2228F7u, 0x4FD0C3E2u, 0xE9472BB8u,
  0x572EE10Fu, 0x3DCCE762u, 0x5E0EE5F7u, 0x337577FFu,
  0x117A6F95u, 0x38291777u, 0x32B8BE85u, 0xFED55A6Du,
  0xE2DA5F48u, 0x1195D723u, 0xCD7CE198u, 0x06D1E8E7u,
  0x56767994u, 0x4BC4A2D4u, 0x4C3647C4u, 0xC2E85577u,
  0xEC52E9F3u, 0x4E98B26Fu, 0x7A08419Au, 0xF2D575C7u
};

static const uint32_t k_prod_px_mix_tbl_7[32] = {
  0x8C1F07B7u, 0xFDAB7E79u, 0x70AA5D6Cu, 0x73AF06BBu,
  0x9A18C3FEu, 0xF215D9EFu, 0x159E3B08u, 0xBC736FEFu,
  0x959C1FEBu, 0x1585D7E9u, 0x018E5D8Eu, 0xD4CE67B5u,
  0xEC1B05F8u, 0x6B1148C4u, 0xDC05AE05u, 0xB01F0CB7u,
  0x4559BB2Eu, 0xA0483FB6u, 0x40EB273Au, 0x1BEEA318u,
  0x3A8CF9E5u, 0x95F4D1CFu, 0xFE9B22A6u, 0x515551E9u,
  0xAA704C70u, 0x76303B4Du, 0x7A4C390Au, 0xF69813F0u,
  0x93E14802u, 0x986DB3BCu, 0x24EC3586u, 0xA7417F08u
};

static const uint32_t k_prod_px_mix_tbl_8[32] = {
  0x0EECE410u, 0xEB929E9Du, 0x4230945Eu, 0x5F84260Fu,
  0x518BD224u, 0x75AE7E25u, 0xA0AD69FDu, 0xEF297D0Cu,
  0x86E5520Bu, 0xF35697A7u, 0xD7103C4Fu, 0x0ABCB167u,
  0xDB8D423Eu, 0x5D82D295u, 0xD6AF3B22u, 0x6763C1D7u,
  0xD9255236u, 0x89AB16EDu, 0x762EAF87u, 0x4E89A3C4u,
  0x212A6403u, 0x5B2FCD48u, 0xFA844D08u, 0xA5A6E1E2u,
  0x5ECFFD42u, 0x278CE2AFu, 0xE0D1106Cu, 0x3F0CF4F6u,
  0xBF94D1FEu, 0x426D1ED5u, 0x0EDB92C3u, 0xAA73AA22u
};

static const uint32_t k_prod_px_mix_tbl_9[32] = {
  0xBFC63A84u, 0x761DF405u, 0x6CFE986Cu, 0x594ADEE1u,
  0xEDE3FF01u, 0xF5F81482u, 0xC3E052E3u, 0x2D94E4F5u,
  0x4593B033u, 0x7C62DF07u, 0x98E9669Fu, 0x7A6EC9C6u,
  0x96969D3Cu, 0x35FBDCFEu, 0x5BB41E91u, 0x3368AD92u,
  0xE22D923Au, 0xC7C9F775u, 0xCE425D17u, 0xB06AD363u,
  0xA735A527u, 0xE3FC3641u, 0xCBDFEF58u, 0x7EC5760Au,
  0xE496637Bu, 0xD1CE86C5u, 0x43B148D7u, 0xE5A25176u,
  0x89C9FECFu, 0x25BAB5B1u, 0x4A26ADCCu, 0x29EC6FC3u
};

static inline uint32_t prod_px_slab_arena_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_slab_arena_reset(prod_px_slab_arena_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x6A09E667u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_0[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_slab_arena_step(prod_px_slab_arena_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_0[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_3[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xA8BB4853u;
      acc = prod_px_slab_arena_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_slab_arena_rotl(acc ^ 0x6A09E667u, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_slab_arena_rebalance(prod_px_slab_arena_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_3[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_slab_arena_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_slab_arena_fold_window(const prod_px_slab_arena_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_0[idx_b];
    h = prod_px_slab_arena_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x6A09E667u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t prod_px_wfq_sched_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_wfq_sched_reset(prod_px_wfq_sched_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x91DED195u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_1[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_wfq_sched_step(prod_px_wfq_sched_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_1[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_4[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xB300F381u;
      acc = prod_px_wfq_sched_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_wfq_sched_rotl(acc ^ 0x91DED195u, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_wfq_sched_rebalance(prod_px_wfq_sched_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_4[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_wfq_sched_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_wfq_sched_fold_window(const prod_px_wfq_sched_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_1[idx_b];
    h = prod_px_wfq_sched_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x91DED195u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t prod_px_rtt_ewma_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_rtt_ewma_reset(prod_px_rtt_ewma_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xB9B3BCC1u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_2[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_rtt_ewma_step(prod_px_rtt_ewma_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_2[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_5[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x85569BF1u;
      acc = prod_px_rtt_ewma_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_rtt_ewma_rotl(acc ^ 0xB9B3BCC1u, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_rtt_ewma_rebalance(prod_px_rtt_ewma_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_5[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_rtt_ewma_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_rtt_ewma_fold_window(const prod_px_rtt_ewma_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_2[idx_b];
    h = prod_px_rtt_ewma_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xB9B3BCC1u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t prod_px_checksum_fold_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_checksum_fold_reset(prod_px_checksum_fold_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xE188A7EFu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_3[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_checksum_fold_step(prod_px_checksum_fold_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_3[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_6[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x6FBC032Fu;
      acc = prod_px_checksum_fold_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_checksum_fold_rotl(acc ^ 0xE188A7EFu, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_checksum_fold_rebalance(prod_px_checksum_fold_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_6[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_checksum_fold_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_checksum_fold_fold_window(const prod_px_checksum_fold_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_3[idx_b];
    h = prod_px_checksum_fold_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xE188A7EFu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t prod_px_hdr_cursor_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_hdr_cursor_reset(prod_px_hdr_cursor_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x095D931Bu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_4[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_hdr_cursor_step(prod_px_hdr_cursor_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_4[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_7[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x7605AA9Fu;
      acc = prod_px_hdr_cursor_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_hdr_cursor_rotl(acc ^ 0x095D931Bu, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_hdr_cursor_rebalance(prod_px_hdr_cursor_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_7[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_hdr_cursor_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_hdr_cursor_fold_window(const prod_px_hdr_cursor_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_4[idx_b];
    h = prod_px_hdr_cursor_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x095D931Bu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t prod_px_stream_quota_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_stream_quota_reset(prod_px_stream_quota_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x31327E49u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_5[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_stream_quota_step(prod_px_stream_quota_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_5[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_8[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x586B52CDu;
      acc = prod_px_stream_quota_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_stream_quota_rotl(acc ^ 0x31327E49u, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_stream_quota_rebalance(prod_px_stream_quota_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_8[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_stream_quota_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_stream_quota_fold_window(const prod_px_stream_quota_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_5[idx_b];
    h = prod_px_stream_quota_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x31327E49u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t prod_px_congestion_pid_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_congestion_pid_reset(prod_px_congestion_pid_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x37026F91u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_8[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_congestion_pid_step(prod_px_congestion_pid_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_8[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_1[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x3ECC1EC1u;
      acc = prod_px_congestion_pid_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_congestion_pid_rotl(acc ^ 0x37026F91u, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_congestion_pid_rebalance(prod_px_congestion_pid_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_1[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_congestion_pid_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_congestion_pid_fold_window(const prod_px_congestion_pid_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_8[idx_b];
    h = prod_px_congestion_pid_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x37026F91u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}


int prod_io_should_seal_writev_batch(uint32_t frame_flags) {
  return ((frame_flags & PROD_IO_FLAG_URGENT) != 0u) ? 1 : 0;
}

uint32_t prod_io_anchor_reserve_slots(const ipc_wire_config_t *cfg, uint32_t deploy_tier) {
  if (!cfg) {
    return 0u;
  }
  if (deploy_tier != PROD_IO_TIER_UNIT && cfg->ack_frame_mode == 2u) {
    return 1u;
  }
  return 0u;
}

static void prod_px_epoch_fold_seal(prod_px_seal_state_t *st,
                                    uint32_t payload_crc32c,
                                    uint32_t seq) {
  uint32_t epoch_page;
  uint32_t w;
  if (!st || !st->active) {
    return;
  }
  w = payload_crc32c ^ (seq * 0x9E3779B1u) ^ st->salt;
  epoch_page = seq >> 6;
  if (epoch_page != 0u) {
    w ^= (epoch_page * 0x517CC1B7u);
  }
  st->word = w;
}

static inline uint32_t prod_px_token_fsm_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_token_fsm_reset(prod_px_token_fsm_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x59076975u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_6[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_token_fsm_step(prod_px_token_fsm_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_6[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_9[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x22B0FA3Du;
      acc = prod_px_token_fsm_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_token_fsm_rotl(acc ^ 0x59076975u, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_token_fsm_rebalance(prod_px_token_fsm_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_9[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_token_fsm_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_token_fsm_fold_window(const prod_px_token_fsm_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_6[idx_b];
    h = prod_px_token_fsm_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x59076975u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t prod_px_credit_win_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_credit_win_reset(prod_px_credit_win_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x80DC54A3u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_7[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_credit_win_step(prod_px_credit_win_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_7[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_0[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x3506626Bu;
      acc = prod_px_credit_win_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_credit_win_rotl(acc ^ 0x80DC54A3u, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_credit_win_rebalance(prod_px_credit_win_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_0[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_credit_win_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_credit_win_fold_window(const prod_px_credit_win_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_7[idx_b];
    h = prod_px_credit_win_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x80DC54A3u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t prod_px_hist_ring_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_hist_ring_reset(prod_px_hist_ring_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xA8B13FCFu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_8[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_hist_ring_step(prod_px_hist_ring_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_8[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_1[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x1F6C0DDBu;
      acc = prod_px_hist_ring_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_hist_ring_rotl(acc ^ 0xA8B13FCFu, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_hist_ring_rebalance(prod_px_hist_ring_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_1[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_hist_ring_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_hist_ring_fold_window(const prod_px_hist_ring_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_8[idx_b];
    h = prod_px_hist_ring_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xA8B13FCFu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t prod_px_lease_map_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_lease_map_reset(prod_px_lease_map_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xD0862AFDu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_9[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_lease_map_step(prod_px_lease_map_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_9[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_2[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xE1B5B509u;
      acc = prod_px_lease_map_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_lease_map_rotl(acc ^ 0xD0862AFDu, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_lease_map_rebalance(prod_px_lease_map_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_2[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_lease_map_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_lease_map_fold_window(const prod_px_lease_map_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_9[idx_b];
    h = prod_px_lease_map_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xD0862AFDu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t prod_px_iov_packer_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_iov_packer_reset(prod_px_iov_packer_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xF85B1629u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_0[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_iov_packer_step(prod_px_iov_packer_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_0[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_3[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xC81B5D79u;
      acc = prod_px_iov_packer_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_iov_packer_rotl(acc ^ 0xF85B1629u, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_iov_packer_rebalance(prod_px_iov_packer_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_3[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_iov_packer_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_iov_packer_fold_window(const prod_px_iov_packer_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_0[idx_b];
    h = prod_px_iov_packer_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xF85B1629u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t prod_px_backpressure_ema_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_backpressure_ema_reset(prod_px_backpressure_ema_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x20300157u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_1[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_backpressure_ema_step(prod_px_backpressure_ema_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_1[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_4[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xD260C4B7u;
      acc = prod_px_backpressure_ema_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_backpressure_ema_rotl(acc ^ 0x20300157u, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_backpressure_ema_rebalance(prod_px_backpressure_ema_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_4[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_backpressure_ema_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_backpressure_ema_fold_window(const prod_px_backpressure_ema_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_1[idx_b];
    h = prod_px_backpressure_ema_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x20300157u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t prod_px_splice_window_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_splice_window_reset(prod_px_splice_window_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x5ED75ABFu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_9[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_splice_window_step(prod_px_splice_window_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_9[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_2[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x0115863Fu;
      acc = prod_px_splice_window_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_splice_window_rotl(acc ^ 0x5ED75ABFu, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_splice_window_rebalance(prod_px_splice_window_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_2[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_splice_window_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_splice_window_fold_window(const prod_px_splice_window_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_9[idx_b];
    h = prod_px_splice_window_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x5ED75ABFu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}


int prod_io_admit_ring_contract(const ipc_wire_config_t *cfg, uint32_t deploy_tier) {
  uint32_t anchor;
  uint64_t frame_bytes;
  uint64_t arena_bytes;
  if (!cfg || !ipc_wire_config_basic_valid(cfg)) {
    return -1;
  }
  if (cfg->enable_credit_ack != 1u || (cfg->ack_frame_mode != 1u && cfg->ack_frame_mode != 2u)) {
    return -1;
  }
  if (cfg->max_frame_payload < 3584u || cfg->max_frame_payload > 5632u || (cfg->max_frame_payload & 511u) != 0u) {
    return -1;
  }
  if (cfg->writev_max_frames < 6u || cfg->writev_max_frames > 13u) {
    return -1;
  }
  if (cfg->credit_window < (2u * cfg->writev_max_frames)) {
    return -1;
  }
  anchor = prod_io_anchor_reserve_slots(cfg, deploy_tier);
  if (deploy_tier != PROD_IO_TIER_UNIT) {
    if (cfg->credit_window < (cfg->hwm_frames + cfg->writev_max_frames + anchor)) {
      return -1;
    }
  } else if (cfg->credit_window <= cfg->hwm_frames) {
    return -1;
  }
  if (cfg->ring_slots < (cfg->credit_window + cfg->writev_max_frames + anchor)) {
    return -1;
  }
  if (cfg->ring_slots > (cfg->credit_window + cfg->writev_max_frames + 1u)) {
    return -1;
  }
  frame_bytes = (uint64_t)IPC_WIRE_HDR_BYTES + (uint64_t)cfg->max_frame_payload;
  arena_bytes = (uint64_t)cfg->ring_slots * frame_bytes;
  return (arena_bytes <= 271488ULL) ? 0 : -1;
}

static uint32_t prod_px_finalize_wire_seal(const prod_px_seal_state_t *st, uint32_t payload_len) {
  uint32_t s;
  uint32_t rot_w;
  uint32_t wire_span;
  uint32_t out;
  if (!st || !st->active) {
    return 0u;
  }
  s = st->rot & 31u;
  rot_w = (s == 0u) ? st->word : ((st->word << s) | (st->word >> (32u - s)));
  wire_span = payload_len + IPC_WIRE_HDR_BYTES;
  out = rot_w ^ (wire_span * 0x27D4EB2Du);
  return (out == 0u) ? 0xA5A55A5Au : out;
}

static inline uint32_t prod_px_frame_pacing_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_frame_pacing_reset(prod_px_frame_pacing_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x4804EC83u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_2[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_frame_pacing_step(prod_px_frame_pacing_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_2[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_5[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xA4B66CE7u;
      acc = prod_px_frame_pacing_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_frame_pacing_rotl(acc ^ 0x4804EC83u, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_frame_pacing_rebalance(prod_px_frame_pacing_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_5[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_frame_pacing_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_frame_pacing_fold_window(const prod_px_frame_pacing_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_2[idx_b];
    h = prod_px_frame_pacing_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x4804EC83u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t prod_px_epoch_window_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_epoch_window_reset(prod_px_epoch_window_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x6FD9D7B1u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_3[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_epoch_window_step(prod_px_epoch_window_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_3[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_6[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x8F1C1455u;
      acc = prod_px_epoch_window_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_epoch_window_rotl(acc ^ 0x6FD9D7B1u, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_epoch_window_rebalance(prod_px_epoch_window_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_6[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_epoch_window_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_epoch_window_fold_window(const prod_px_epoch_window_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_3[idx_b];
    h = prod_px_epoch_window_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x6FD9D7B1u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t prod_px_audit_ledger_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_audit_ledger_reset(prod_px_audit_ledger_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x97AEC2DDu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_4[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_audit_ledger_step(prod_px_audit_ledger_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_4[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_7[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x9165BF85u;
      acc = prod_px_audit_ledger_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_audit_ledger_rotl(acc ^ 0x97AEC2DDu, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_audit_ledger_rebalance(prod_px_audit_ledger_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_7[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_audit_ledger_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_audit_ledger_fold_window(const prod_px_audit_ledger_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_4[idx_b];
    h = prod_px_audit_ledger_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x97AEC2DDu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t prod_px_burst_shaper_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_burst_shaper_reset(prod_px_burst_shaper_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xBF83AE0Bu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_5[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_burst_shaper_step(prod_px_burst_shaper_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_5[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_8[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x7BCB27F3u;
      acc = prod_px_burst_shaper_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_burst_shaper_rotl(acc ^ 0xBF83AE0Bu, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_burst_shaper_rebalance(prod_px_burst_shaper_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_8[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_burst_shaper_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_burst_shaper_fold_window(const prod_px_burst_shaper_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_5[idx_b];
    h = prod_px_burst_shaper_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xBF83AE0Bu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t prod_px_drain_tracker_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_drain_tracker_reset(prod_px_drain_tracker_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xE7589937u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_6[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_drain_tracker_step(prod_px_drain_tracker_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_6[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_9[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x4210CF23u;
      acc = prod_px_drain_tracker_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_drain_tracker_rotl(acc ^ 0xE7589937u, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_drain_tracker_rebalance(prod_px_drain_tracker_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_9[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_drain_tracker_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_drain_tracker_fold_window(const prod_px_drain_tracker_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_6[idx_b];
    h = prod_px_drain_tracker_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xE7589937u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t prod_px_lane_arbiter_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_lane_arbiter_reset(prod_px_lane_arbiter_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x0F2D8465u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_7[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_lane_arbiter_step(prod_px_lane_arbiter_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_7[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_0[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x54667691u;
      acc = prod_px_lane_arbiter_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_lane_arbiter_rotl(acc ^ 0x0F2D8465u, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_lane_arbiter_rebalance(prod_px_lane_arbiter_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_0[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_lane_arbiter_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_lane_arbiter_fold_window(const prod_px_lane_arbiter_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_7[idx_b];
    h = prod_px_lane_arbiter_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x0F2D8465u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t prod_px_quorum_gate_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void prod_px_quorum_gate_reset(prod_px_quorum_gate_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x86AC45EBu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_prod_px_mix_tbl_0[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t prod_px_quorum_gate_step(prod_px_quorum_gate_ctx_t *ctx,
                             const uint8_t *buf,
                             size_t len,
                             uint32_t lane_id) {
  size_t i;
  uint32_t acc;
  uint32_t slot;
  if (!ctx) {
    return 0u;
  }
  slot = lane_id & 15u;
  acc = ctx->digest_state ^ k_prod_px_mix_tbl_0[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_prod_px_mix_tbl_3[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xEB7B2E6Fu;
      acc = prod_px_quorum_gate_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = prod_px_quorum_gate_rotl(acc ^ 0x86AC45EBu, 11u);
  }
  ctx->byte_accum += (uint64_t)len;
  ctx->tick_clock += 1ULL;
  ctx->slots[slot] = (ctx->slots[slot] + (uint32_t)len + 1u) & 0x7FFFFFFFu;
  ctx->active_mask |= (1u << slot);
  if (ctx->slots[slot] > ctx->watermark_hi) {
    ctx->fault_flags |= (1u << (slot & 7u));
    ctx->head_idx = (ctx->head_idx + 1u) & 15u;
  } else if (ctx->slots[slot] <= ctx->watermark_lo) {
    ctx->fault_flags &= ~(1u << (slot & 7u));
    ctx->tail_idx = (ctx->tail_idx + 1u) & 15u;
  }
  ctx->digest_state = acc;
  return acc;
}

static int prod_px_quorum_gate_rebalance(prod_px_quorum_gate_ctx_t *ctx,
                             uint32_t budget,
                             uint32_t *out_credit) {
  uint32_t i;
  uint32_t total = 0u;
  uint32_t max_w = 0u;
  uint32_t min_w = 0xFFFFFFFFu;
  if (!ctx || budget == 0u) {
    if (out_credit) {
      *out_credit = 0u;
    }
    return -1;
  }
  for (i = 0u; i < 16u; ++i) {
    if ((ctx->active_mask & (1u << i)) != 0u) {
      uint32_t cur = ctx->slots[i] + ctx->weights[i];
      total += cur;
      if (cur > max_w) {
        max_w = cur;
      }
      if (cur < min_w) {
        min_w = cur;
      }
      ctx->slots[i] = (cur > budget) ? (cur - budget) : (cur >> 1);
    } else {
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_prod_px_mix_tbl_3[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= prod_px_quorum_gate_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t prod_px_quorum_gate_fold_window(const prod_px_quorum_gate_ctx_t *ctx,
                                    uint32_t seq_lo,
                                    uint32_t seq_hi) {
  uint32_t h;
  uint32_t s;
  if (!ctx || seq_hi < seq_lo) {
    return 0u;
  }
  h = ctx->digest_state ^ (uint32_t)(ctx->byte_accum & 0xFFFFFFFFULL);
  for (s = seq_lo; s <= seq_hi && (s - seq_lo) < 32u; ++s) {
    uint32_t idx_a = s & 15u;
    uint32_t idx_b = (s * 7u) & 31u;
    uint32_t term = ctx->slots[idx_a] ^ k_prod_px_mix_tbl_0[idx_b];
    h = prod_px_quorum_gate_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x86AC45EBu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

uint32_t prod_px_runtime_selftest_digest(uint32_t seed_in) {
  uint8_t sample[8];
  uint32_t acc = seed_in ^ 0x5A5AA5A5u;
  uint32_t cred = 0u;
  size_t k;
  for (k = 0u; k < sizeof(sample); ++k) {
    sample[k] = (uint8_t)((seed_in >> ((k & 3u) * 8u)) ^ (uint32_t)(k * 19u));
  }
  {
    prod_px_slab_arena_ctx_t st;
    prod_px_slab_arena_reset(&st, 16u + (uint32_t)0u, 64u + (uint32_t)(0u * 8u));
    acc ^= prod_px_slab_arena_step(&st, sample, sizeof(sample), (uint32_t)0u);
    if (prod_px_slab_arena_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_slab_arena_fold_window(&st, 0u, 7u);
  }
  {
    prod_px_wfq_sched_ctx_t st;
    prod_px_wfq_sched_reset(&st, 16u + (uint32_t)1u, 64u + (uint32_t)(1u * 8u));
    acc ^= prod_px_wfq_sched_step(&st, sample, sizeof(sample), (uint32_t)1u);
    if (prod_px_wfq_sched_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_wfq_sched_fold_window(&st, 0u, 7u);
  }
  {
    prod_px_rtt_ewma_ctx_t st;
    prod_px_rtt_ewma_reset(&st, 16u + (uint32_t)2u, 64u + (uint32_t)(2u * 8u));
    acc ^= prod_px_rtt_ewma_step(&st, sample, sizeof(sample), (uint32_t)2u);
    if (prod_px_rtt_ewma_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_rtt_ewma_fold_window(&st, 0u, 7u);
  }
  {
    prod_px_checksum_fold_ctx_t st;
    prod_px_checksum_fold_reset(&st, 16u + (uint32_t)3u, 64u + (uint32_t)(3u * 8u));
    acc ^= prod_px_checksum_fold_step(&st, sample, sizeof(sample), (uint32_t)3u);
    if (prod_px_checksum_fold_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_checksum_fold_fold_window(&st, 0u, 7u);
  }
  {
    prod_px_hdr_cursor_ctx_t st;
    prod_px_hdr_cursor_reset(&st, 16u + (uint32_t)4u, 64u + (uint32_t)(4u * 8u));
    acc ^= prod_px_hdr_cursor_step(&st, sample, sizeof(sample), (uint32_t)4u);
    if (prod_px_hdr_cursor_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_hdr_cursor_fold_window(&st, 0u, 7u);
  }
  {
    prod_px_stream_quota_ctx_t st;
    prod_px_stream_quota_reset(&st, 16u + (uint32_t)5u, 64u + (uint32_t)(5u * 8u));
    acc ^= prod_px_stream_quota_step(&st, sample, sizeof(sample), (uint32_t)5u);
    if (prod_px_stream_quota_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_stream_quota_fold_window(&st, 0u, 7u);
  }
  {
    prod_px_token_fsm_ctx_t st;
    prod_px_token_fsm_reset(&st, 16u + (uint32_t)6u, 64u + (uint32_t)(6u * 8u));
    acc ^= prod_px_token_fsm_step(&st, sample, sizeof(sample), (uint32_t)6u);
    if (prod_px_token_fsm_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_token_fsm_fold_window(&st, 0u, 7u);
  }
  {
    prod_px_credit_win_ctx_t st;
    prod_px_credit_win_reset(&st, 16u + (uint32_t)7u, 64u + (uint32_t)(7u * 8u));
    acc ^= prod_px_credit_win_step(&st, sample, sizeof(sample), (uint32_t)7u);
    if (prod_px_credit_win_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_credit_win_fold_window(&st, 0u, 7u);
  }
  {
    prod_px_hist_ring_ctx_t st;
    prod_px_hist_ring_reset(&st, 16u + (uint32_t)8u, 64u + (uint32_t)(8u * 8u));
    acc ^= prod_px_hist_ring_step(&st, sample, sizeof(sample), (uint32_t)8u);
    if (prod_px_hist_ring_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_hist_ring_fold_window(&st, 0u, 7u);
  }
  {
    prod_px_lease_map_ctx_t st;
    prod_px_lease_map_reset(&st, 16u + (uint32_t)9u, 64u + (uint32_t)(9u * 8u));
    acc ^= prod_px_lease_map_step(&st, sample, sizeof(sample), (uint32_t)9u);
    if (prod_px_lease_map_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_lease_map_fold_window(&st, 0u, 7u);
  }
  {
    prod_px_iov_packer_ctx_t st;
    prod_px_iov_packer_reset(&st, 16u + (uint32_t)10u, 64u + (uint32_t)(10u * 8u));
    acc ^= prod_px_iov_packer_step(&st, sample, sizeof(sample), (uint32_t)10u);
    if (prod_px_iov_packer_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_iov_packer_fold_window(&st, 0u, 7u);
  }
  {
    prod_px_backpressure_ema_ctx_t st;
    prod_px_backpressure_ema_reset(&st, 16u + (uint32_t)11u, 64u + (uint32_t)(11u * 8u));
    acc ^= prod_px_backpressure_ema_step(&st, sample, sizeof(sample), (uint32_t)11u);
    if (prod_px_backpressure_ema_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_backpressure_ema_fold_window(&st, 0u, 7u);
  }
  {
    prod_px_frame_pacing_ctx_t st;
    prod_px_frame_pacing_reset(&st, 16u + (uint32_t)12u, 64u + (uint32_t)(12u * 8u));
    acc ^= prod_px_frame_pacing_step(&st, sample, sizeof(sample), (uint32_t)12u);
    if (prod_px_frame_pacing_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_frame_pacing_fold_window(&st, 0u, 7u);
  }
  {
    prod_px_epoch_window_ctx_t st;
    prod_px_epoch_window_reset(&st, 16u + (uint32_t)13u, 64u + (uint32_t)(13u * 8u));
    acc ^= prod_px_epoch_window_step(&st, sample, sizeof(sample), (uint32_t)13u);
    if (prod_px_epoch_window_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_epoch_window_fold_window(&st, 0u, 7u);
  }
  {
    prod_px_audit_ledger_ctx_t st;
    prod_px_audit_ledger_reset(&st, 16u + (uint32_t)14u, 64u + (uint32_t)(14u * 8u));
    acc ^= prod_px_audit_ledger_step(&st, sample, sizeof(sample), (uint32_t)14u);
    if (prod_px_audit_ledger_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_audit_ledger_fold_window(&st, 0u, 7u);
  }
  {
    prod_px_burst_shaper_ctx_t st;
    prod_px_burst_shaper_reset(&st, 16u + (uint32_t)15u, 64u + (uint32_t)(15u * 8u));
    acc ^= prod_px_burst_shaper_step(&st, sample, sizeof(sample), (uint32_t)15u);
    if (prod_px_burst_shaper_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_burst_shaper_fold_window(&st, 0u, 7u);
  }
  {
    prod_px_drain_tracker_ctx_t st;
    prod_px_drain_tracker_reset(&st, 16u + (uint32_t)16u, 64u + (uint32_t)(16u * 8u));
    acc ^= prod_px_drain_tracker_step(&st, sample, sizeof(sample), (uint32_t)16u);
    if (prod_px_drain_tracker_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_drain_tracker_fold_window(&st, 0u, 7u);
  }
  {
    prod_px_lane_arbiter_ctx_t st;
    prod_px_lane_arbiter_reset(&st, 16u + (uint32_t)17u, 64u + (uint32_t)(17u * 8u));
    acc ^= prod_px_lane_arbiter_step(&st, sample, sizeof(sample), (uint32_t)17u);
    if (prod_px_lane_arbiter_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_lane_arbiter_fold_window(&st, 0u, 7u);
  }
  {
    prod_px_congestion_pid_ctx_t st;
    prod_px_congestion_pid_reset(&st, 16u + (uint32_t)18u, 64u + (uint32_t)(18u * 8u));
    acc ^= prod_px_congestion_pid_step(&st, sample, sizeof(sample), (uint32_t)18u);
    if (prod_px_congestion_pid_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_congestion_pid_fold_window(&st, 0u, 7u);
  }
  {
    prod_px_splice_window_ctx_t st;
    prod_px_splice_window_reset(&st, 16u + (uint32_t)19u, 64u + (uint32_t)(19u * 8u));
    acc ^= prod_px_splice_window_step(&st, sample, sizeof(sample), (uint32_t)19u);
    if (prod_px_splice_window_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_splice_window_fold_window(&st, 0u, 7u);
  }
  {
    prod_px_quorum_gate_ctx_t st;
    prod_px_quorum_gate_reset(&st, 16u + (uint32_t)20u, 64u + (uint32_t)(20u * 8u));
    acc ^= prod_px_quorum_gate_step(&st, sample, sizeof(sample), (uint32_t)20u);
    if (prod_px_quorum_gate_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= prod_px_quorum_gate_fold_window(&st, 0u, 7u);
  }
  return acc;
}


uint32_t prod_io_compute_hdr_seal(const ipc_wire_config_t *cfg,
                                  uint32_t seq,
                                  uint32_t payload_len,
                                  uint32_t flags,
                                  uint32_t payload_crc32c) {
  prod_px_seal_state_t st;
  prod_px_cursor_bind_seal(cfg, seq, flags, &st);
  if (!st.active) {
    return 0u;
  }
  prod_px_epoch_fold_seal(&st, payload_crc32c, seq);
  return prod_px_finalize_wire_seal(&st, payload_len);
}
