#include "gamma_bridge_engine.h"
#include <string.h>

static const uint16_t k_gamma_hop_bytes[4] = { 0u, 105u, 168u, 248u };

static uint32_t gamma_gx_epoch_lane_nibble(uint8_t trace_mode) {
  return (((uint32_t)trace_mode & 0x7u) ^ 0x5u) & 0xFu;
}

static const uint32_t k_gamma_gx_mix_tbl_0[32] = {
  0xB65C2817u, 0x645C7B8Eu, 0x20576C59u, 0x8E08A603u,
  0x6174DB9Eu, 0xDE7273BFu, 0x3A31350Au, 0xBDFD665Au,
  0xED3E14A4u, 0x1630D57Fu, 0x609B07C9u, 0x533455FCu,
  0xB5F5E588u, 0x74BDD644u, 0xD9A3FB03u, 0xDD776AD2u,
  0x1A33DB5Fu, 0xB4EDB119u, 0x4B9CA5AFu, 0xB0783DB7u,
  0x4A75E717u, 0xA6BC5D0Eu, 0x96DC2B1Du, 0xF26AD48Au,
  0xCB8AA28Au, 0xFEA09065u, 0x9902D99Cu, 0x29E04BB8u,
  0x5E3213B2u, 0x4671A81Au, 0x54B668B8u, 0x6AFEF6C8u
};

static const uint32_t k_gamma_gx_mix_tbl_1[32] = {
  0x495061F2u, 0xF48600BBu, 0x388183D4u, 0x2F4B1C35u,
  0x7319C44Au, 0x5D0B5044u, 0x80ED3C52u, 0xFAE8E719u,
  0xDCC7555Fu, 0x372F4B77u, 0xD79B0150u, 0x88A7888Cu,
  0x1C6A0626u, 0x1C58F82Bu, 0x41BF856Au, 0xF1FDC833u,
  0x3C3276A9u, 0x989ED020u, 0x0244E2BEu, 0xD2EAABB3u,
  0x706522A4u, 0xD44C446Eu, 0xCD241B6Bu, 0x157DCFB7u,
  0x51EB0C25u, 0xD78BC530u, 0x6A7E1FAFu, 0x3EC8E9DEu,
  0x894A2AE6u, 0x0068C9D7u, 0x6AA40DB3u, 0x46CA6CDAu
};

static const uint32_t k_gamma_gx_mix_tbl_2[32] = {
  0x1C0B92CAu, 0xAFE5EE59u, 0xE9B98DCFu, 0xEFAF61DBu,
  0x0EAEF648u, 0x001B0F9Du, 0x066DFB36u, 0xC7C5E52Bu,
  0xCCC1C9BEu, 0x866E0413u, 0x5C865E5Eu, 0xC604E7FCu,
  0xD28B6210u, 0xBAD3A5CEu, 0xDBFB39E0u, 0x82E83E93u,
  0x07220EE9u, 0x03B2FADCu, 0xB243C799u, 0x130CAB3Du,
  0x4759E3CFu, 0xA16B5AF1u, 0x94C61228u, 0x14FF0E51u,
  0x67A6921Eu, 0xA336A44Au, 0xA022867Eu, 0x931522BCu,
  0x0ACB88DCu, 0xB3784C3Eu, 0x1C937C56u, 0xCDA28BFAu
};

static const uint32_t k_gamma_gx_mix_tbl_3[32] = {
  0xAB494E3Cu, 0xDF36F4F1u, 0xC675AFC6u, 0x19D6BFACu,
  0xA7E34334u, 0x62B7F8B8u, 0xD3290455u, 0xB736C05Cu,
  0x3DDDAD45u, 0xC2124ECDu, 0xB3E080C1u, 0x23F453A1u,
  0x667E12B0u, 0x740565FEu, 0xA8B4DA08u, 0xAC0A6462u,
  0xD4F5411Cu, 0x509D4D1Du, 0xCF6CA7B3u, 0x9F33761Au,
  0xCC512D69u, 0x58B6B0A9u, 0x63085895u, 0xF95E59A0u,
  0x932916A8u, 0x28681374u, 0x8AB4A1E0u, 0x75679DD8u,
  0x88FCF695u, 0x8587A64Cu, 0x901B4680u, 0x9F25B3A5u
};

static const uint32_t k_gamma_gx_mix_tbl_4[32] = {
  0x4094EFD6u, 0x7C7E0217u, 0xCD6E9C6Au, 0xDA48DA27u,
  0x7E220298u, 0x13D96822u, 0x8EEE67B9u, 0x3094036Du,
  0x6510B6F4u, 0x4545D5A1u, 0xC2E27412u, 0x477BB366u,
  0xE0F35DBCu, 0x36BCADB8u, 0x9B4557E2u, 0x65558FAEu,
  0x254D0B59u, 0x6B7F7B90u, 0xF62A1147u, 0xAAC393E2u,
  0xCB9FE2E4u, 0x51EFBED7u, 0x68C3E40Au, 0x2A326553u,
  0xC9A5BA72u, 0x3D85F4C5u, 0x009E1574u, 0x29F89DA0u,
  0x9F927E65u, 0x8D2A3794u, 0xE850206Du, 0x255C8B83u
};

static const uint32_t k_gamma_gx_mix_tbl_5[32] = {
  0x15A786ABu, 0x56F7AB28u, 0x63910602u, 0x412CBC96u,
  0x9F17E300u, 0x3114445Du, 0x33DB33BFu, 0x0F9227A1u,
  0xDCEC7E15u, 0x7225EFF0u, 0xF5CC3E56u, 0x79EBAAF9u,
  0x671E6032u, 0x1AFBD458u, 0x473D44A5u, 0x7958A401u,
  0xBB776068u, 0x22C76CFBu, 0x14D507A8u, 0xA697BB14u,
  0x6BAF08F5u, 0x5ECFBD3Fu, 0x8C986888u, 0x3EC71BD4u,
  0x7E0A18BDu, 0x389BEF31u, 0x0A9EB5B8u, 0xFEDCD1E0u,
  0x24B27FAFu, 0xB554A416u, 0x52A66E52u, 0x3059AAC4u
};

static const uint32_t k_gamma_gx_mix_tbl_6[32] = {
  0x1EAE9D03u, 0x78B57FDAu, 0xD0483B1Eu, 0x4A08AB97u,
  0x4DD1D581u, 0xBEDEC693u, 0x5110B022u, 0xD4ECFA00u,
  0xF38142D9u, 0xDBD1D1E2u, 0x9D73762Du, 0xCC70CE3Au,
  0x3044C030u, 0xF2F5280Bu, 0x8248FA16u, 0x9B018DA3u,
  0xE0AB18F4u, 0x5FA33874u, 0x1D992653u, 0x89A3D616u,
  0x9BA4362Du, 0x3395F06Fu, 0x46C1B260u, 0xEF57C8EEu,
  0xF3113F1Eu, 0xE492C865u, 0x2E373D33u, 0xA1802A4Fu,
  0x69B08B6Au, 0x1504D00Eu, 0xA73D2901u, 0xFF35574Fu
};

static const uint32_t k_gamma_gx_mix_tbl_7[32] = {
  0x6F1B75C7u, 0x41A8CCACu, 0xF154D633u, 0x31722666u,
  0x60003FB0u, 0xBCBE43ADu, 0x972369B5u, 0xE80176B7u,
  0xD1736C1Fu, 0x5E2086B5u, 0x5157EAA7u, 0x7376456Au,
  0x8DA98FD6u, 0x89163FF9u, 0x6C9F0572u, 0x68CE14DAu,
  0xC59DB10Bu, 0x6EB62DFBu, 0xBAAA1D90u, 0x508012F8u,
  0x058FE43Eu, 0x5A46B52Cu, 0x18BC489Au, 0x326243F5u,
  0x4D8DC60Eu, 0xF6B67886u, 0x2D50883Eu, 0x5C87B869u,
  0x0689664Bu, 0x13E43695u, 0x6B7AE0C3u, 0x98AB4292u
};

static const uint32_t k_gamma_gx_mix_tbl_8[32] = {
  0xEC095A20u, 0x3AC19E1Cu, 0xBB04A87Eu, 0x0713B9C7u,
  0x12E24FA9u, 0x5D85C4E4u, 0xEFB28455u, 0x87955641u,
  0x3C3B9AD2u, 0xDE943950u, 0x2F9E5708u, 0x91A9105Bu,
  0x94E06039u, 0xD6EB96E4u, 0xFBB0B764u, 0xA5911F3Au,
  0x2D5E0D3Cu, 0xDE5ACEC6u, 0x684BF3D8u, 0x469BB11Cu,
  0x24149C07u, 0xC754439Fu, 0xB4063529u, 0xB4E19D80u,
  0x8170DF9Bu, 0x64F03878u, 0x3BFC92B0u, 0x42BC2E79u,
  0x54D4C3DFu, 0x0AE9AD12u, 0x0DC3274Cu, 0x09F23659u
};

static const uint32_t k_gamma_gx_mix_tbl_9[32] = {
  0x5CB2B074u, 0x69122540u, 0x2CBF9F7Eu, 0x4D0553C2u,
  0xA66C6413u, 0x9AB2FC66u, 0x0C680AC6u, 0xDA879AF6u,
  0xC83AAB1Du, 0x71A7DBBFu, 0x920156D0u, 0xEAC7DA21u,
  0xEEF6F64Fu, 0x8AC3D62Au, 0xC9AC074Eu, 0xC0B6451Cu,
  0xEF5654F1u, 0x0758E03Bu, 0x612E4505u, 0x0EC459DEu,
  0x365C59C8u, 0x94094D6Cu, 0x1166141Bu, 0x3D619AD1u,
  0xDD52C8BFu, 0xA6DAC81Bu, 0x24C18260u, 0x2B06B09Au,
  0x8B5A3A2Fu, 0x0189F0AAu, 0x0396C6D9u, 0x707631FFu
};

static inline uint32_t gamma_gx_slab_arena_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_slab_arena_reset(gamma_gx_slab_arena_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x27182819u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_0[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_slab_arena_step(gamma_gx_slab_arena_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_0[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_3[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xE5AA862Du;
      acc = gamma_gx_slab_arena_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_slab_arena_rotl(acc ^ 0x27182819u, 11u);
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

static int gamma_gx_slab_arena_rebalance(gamma_gx_slab_arena_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_3[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_slab_arena_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_slab_arena_fold_window(const gamma_gx_slab_arena_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_0[idx_b];
    h = gamma_gx_slab_arena_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x27182819u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t gamma_gx_wfq_sched_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_wfq_sched_reset(gamma_gx_wfq_sched_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x4EED1345u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_1[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_wfq_sched_step(gamma_gx_wfq_sched_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_1[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_4[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xFE113DFFu;
      acc = gamma_gx_wfq_sched_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_wfq_sched_rotl(acc ^ 0x4EED1345u, 11u);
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

static int gamma_gx_wfq_sched_rebalance(gamma_gx_wfq_sched_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_4[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_wfq_sched_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_wfq_sched_fold_window(const gamma_gx_wfq_sched_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_1[idx_b];
    h = gamma_gx_wfq_sched_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x4EED1345u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t gamma_gx_rtt_ewma_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_rtt_ewma_reset(gamma_gx_rtt_ewma_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x76C1FE73u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_2[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_rtt_ewma_step(gamma_gx_rtt_ewma_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_2[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_5[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xC847558Fu;
      acc = gamma_gx_rtt_ewma_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_rtt_ewma_rotl(acc ^ 0x76C1FE73u, 11u);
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

static int gamma_gx_rtt_ewma_rebalance(gamma_gx_rtt_ewma_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_5[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_rtt_ewma_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_rtt_ewma_fold_window(const gamma_gx_rtt_ewma_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_2[idx_b];
    h = gamma_gx_rtt_ewma_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x76C1FE73u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t gamma_gx_checksum_fold_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_checksum_fold_reset(gamma_gx_checksum_fold_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x9E96E99Fu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_3[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_checksum_fold_step(gamma_gx_checksum_fold_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_3[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_6[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x22ADCD51u;
      acc = gamma_gx_checksum_fold_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_checksum_fold_rotl(acc ^ 0x9E96E99Fu, 11u);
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

static int gamma_gx_checksum_fold_rebalance(gamma_gx_checksum_fold_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_6[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_checksum_fold_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_checksum_fold_fold_window(const gamma_gx_checksum_fold_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_3[idx_b];
    h = gamma_gx_checksum_fold_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x9E96E99Fu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t gamma_gx_hdr_cursor_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_hdr_cursor_reset(gamma_gx_hdr_cursor_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xC66BD4CDu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_4[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_hdr_cursor_step(gamma_gx_hdr_cursor_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_4[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_7[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x3B1464E1u;
      acc = gamma_gx_hdr_cursor_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_hdr_cursor_rotl(acc ^ 0xC66BD4CDu, 11u);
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

static int gamma_gx_hdr_cursor_rebalance(gamma_gx_hdr_cursor_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_7[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_hdr_cursor_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_hdr_cursor_fold_window(const gamma_gx_hdr_cursor_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_4[idx_b];
    h = gamma_gx_hdr_cursor_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xC66BD4CDu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t gamma_gx_stream_quota_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_stream_quota_reset(gamma_gx_stream_quota_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xEE40BFF9u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_5[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_stream_quota_step(gamma_gx_stream_quota_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_5[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_8[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x157A9CB3u;
      acc = gamma_gx_stream_quota_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_stream_quota_rotl(acc ^ 0xEE40BFF9u, 11u);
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

static int gamma_gx_stream_quota_rebalance(gamma_gx_stream_quota_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_8[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_stream_quota_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_stream_quota_fold_window(const gamma_gx_stream_quota_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_5[idx_b];
    h = gamma_gx_stream_quota_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xEE40BFF9u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t gamma_gx_congestion_pid_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_congestion_pid_reset(gamma_gx_congestion_pid_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xF410B143u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_8[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_congestion_pid_step(gamma_gx_congestion_pid_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_8[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_1[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x73DDD0BFu;
      acc = gamma_gx_congestion_pid_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_congestion_pid_rotl(acc ^ 0xF410B143u, 11u);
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

static int gamma_gx_congestion_pid_rebalance(gamma_gx_congestion_pid_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_1[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_congestion_pid_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_congestion_pid_fold_window(const gamma_gx_congestion_pid_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_8[idx_b];
    h = gamma_gx_congestion_pid_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xF410B143u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}


static uint32_t gamma_gx_pack_seq_word(uint32_t hop_seq, uint8_t trace_mode) {
  uint32_t nib = gamma_gx_epoch_lane_nibble(trace_mode);
  uint32_t clamped = hop_seq & 0x0FFFFFFFu;
  return (clamped << 4) | nib;
}

static int gamma_gx_dual_scratch_gate(const h2_wire_policy_t *pol) {
  uint64_t scratch_sum;
  uint64_t ring_bytes;
  if (!pol) {
    return 0;
  }
  if (pol->hpack_min_evict_ack != 1u || pol->hpack_dyn_table_bytes > 1024u) {
    return 0;
  }
  if (pol->extpri_quantum_bytes != 1024u && pol->extpri_quantum_bytes != 2048u) {
    return 0;
  }
  scratch_sum = 2ULL * (uint64_t)pol->hpack_dyn_table_bytes + (uint64_t)pol->max_header_list_bytes;
  if (scratch_sum > 3408ULL) {
    return 0;
  }
  ring_bytes = (uint64_t)pol->max_concurrent_streams * (uint64_t)pol->extpri_quantum_bytes;
  return (ring_bytes <= 49152ULL) ? 1 : 0;
}

static inline uint32_t gamma_gx_token_fsm_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_token_fsm_reset(gamma_gx_token_fsm_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x1615AB27u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_6[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_token_fsm_step(gamma_gx_token_fsm_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_6[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_9[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x6FA13443u;
      acc = gamma_gx_token_fsm_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_token_fsm_rotl(acc ^ 0x1615AB27u, 11u);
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

static int gamma_gx_token_fsm_rebalance(gamma_gx_token_fsm_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_9[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_token_fsm_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_token_fsm_fold_window(const gamma_gx_token_fsm_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_6[idx_b];
    h = gamma_gx_token_fsm_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x1615AB27u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t gamma_gx_credit_win_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_credit_win_reset(gamma_gx_credit_win_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x3DEA9653u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_7[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_credit_win_step(gamma_gx_credit_win_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_7[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_0[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x7817AC15u;
      acc = gamma_gx_credit_win_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_credit_win_rotl(acc ^ 0x3DEA9653u, 11u);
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

static int gamma_gx_credit_win_rebalance(gamma_gx_credit_win_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_0[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_credit_win_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_credit_win_fold_window(const gamma_gx_credit_win_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_7[idx_b];
    h = gamma_gx_credit_win_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x3DEA9653u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t gamma_gx_hist_ring_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_hist_ring_reset(gamma_gx_hist_ring_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x65BF8181u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_8[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_hist_ring_step(gamma_gx_hist_ring_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_8[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_1[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x527DC3A5u;
      acc = gamma_gx_hist_ring_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_hist_ring_rotl(acc ^ 0x65BF8181u, 11u);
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

static int gamma_gx_hist_ring_rebalance(gamma_gx_hist_ring_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_1[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_hist_ring_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_hist_ring_fold_window(const gamma_gx_hist_ring_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_8[idx_b];
    h = gamma_gx_hist_ring_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x65BF8181u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t gamma_gx_lease_map_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_lease_map_reset(gamma_gx_lease_map_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x8D946CADu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_9[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_lease_map_step(gamma_gx_lease_map_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_9[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_2[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xACA47B77u;
      acc = gamma_gx_lease_map_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_lease_map_rotl(acc ^ 0x8D946CADu, 11u);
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

static int gamma_gx_lease_map_rebalance(gamma_gx_lease_map_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_2[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_lease_map_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_lease_map_fold_window(const gamma_gx_lease_map_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_9[idx_b];
    h = gamma_gx_lease_map_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x8D946CADu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t gamma_gx_iov_packer_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_iov_packer_reset(gamma_gx_iov_packer_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xB56957DBu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_0[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_iov_packer_step(gamma_gx_iov_packer_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_0[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_3[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x850A9307u;
      acc = gamma_gx_iov_packer_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_iov_packer_rotl(acc ^ 0xB56957DBu, 11u);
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

static int gamma_gx_iov_packer_rebalance(gamma_gx_iov_packer_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_3[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_iov_packer_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_iov_packer_fold_window(const gamma_gx_iov_packer_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_0[idx_b];
    h = gamma_gx_iov_packer_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xB56957DBu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t gamma_gx_backpressure_ema_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_backpressure_ema_reset(gamma_gx_backpressure_ema_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xDD3E4307u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_1[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_backpressure_ema_step(gamma_gx_backpressure_ema_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_1[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_4[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x9F710AC9u;
      acc = gamma_gx_backpressure_ema_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_backpressure_ema_rotl(acc ^ 0xDD3E4307u, 11u);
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

static int gamma_gx_backpressure_ema_rebalance(gamma_gx_backpressure_ema_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_4[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_backpressure_ema_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_backpressure_ema_fold_window(const gamma_gx_backpressure_ema_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_1[idx_b];
    h = gamma_gx_backpressure_ema_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xDD3E4307u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t gamma_gx_splice_window_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_splice_window_reset(gamma_gx_splice_window_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x1BE59C6Fu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_9[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_splice_window_step(gamma_gx_splice_window_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_9[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_2[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x4C044841u;
      acc = gamma_gx_splice_window_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_splice_window_rotl(acc ^ 0x1BE59C6Fu, 11u);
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

static int gamma_gx_splice_window_rebalance(gamma_gx_splice_window_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_2[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_splice_window_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_splice_window_fold_window(const gamma_gx_splice_window_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_9[idx_b];
    h = gamma_gx_splice_window_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x1BE59C6Fu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}


size_t gamma_bridge_hop_wire_bytes(uint8_t bridge_trace_mode) {
  if (bridge_trace_mode >= 1u && bridge_trace_mode <= 3u) {
    return (size_t)k_gamma_hop_bytes[bridge_trace_mode];
  }
  return 0u;
}

static void gamma_gx_encode_hex8_ascii(uint32_t packed, uint8_t out_hex[8]) {
  static const char k_hex[16] = {
    '0', '1', '2', '3', '4', '5', '6', '7',
    '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'
  };
  int i;
  for (i = 7; i >= 0; --i) {
    out_hex[i] = (uint8_t)k_hex[packed & 0xFu];
    packed >>= 4;
  }
}

static inline uint32_t gamma_gx_frame_pacing_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_frame_pacing_reset(gamma_gx_frame_pacing_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x05132E35u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_2[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_frame_pacing_step(gamma_gx_frame_pacing_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_2[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_5[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xE9A7A299u;
      acc = gamma_gx_frame_pacing_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_frame_pacing_rotl(acc ^ 0x05132E35u, 11u);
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

static int gamma_gx_frame_pacing_rebalance(gamma_gx_frame_pacing_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_5[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_frame_pacing_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_frame_pacing_fold_window(const gamma_gx_frame_pacing_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_2[idx_b];
    h = gamma_gx_frame_pacing_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x05132E35u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t gamma_gx_epoch_window_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_epoch_window_reset(gamma_gx_epoch_window_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x2CE81961u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_3[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_epoch_window_step(gamma_gx_epoch_window_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_3[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_6[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xC20DDA2Bu;
      acc = gamma_gx_epoch_window_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_epoch_window_rotl(acc ^ 0x2CE81961u, 11u);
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

static int gamma_gx_epoch_window_rebalance(gamma_gx_epoch_window_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_6[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_epoch_window_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_epoch_window_fold_window(const gamma_gx_epoch_window_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_3[idx_b];
    h = gamma_gx_epoch_window_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x2CE81961u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t gamma_gx_audit_ledger_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_audit_ledger_reset(gamma_gx_audit_ledger_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x54BD048Fu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_4[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_audit_ledger_step(gamma_gx_audit_ledger_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_4[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_7[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xDC7471FBu;
      acc = gamma_gx_audit_ledger_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_audit_ledger_rotl(acc ^ 0x54BD048Fu, 11u);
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

static int gamma_gx_audit_ledger_rebalance(gamma_gx_audit_ledger_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_7[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_audit_ledger_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_audit_ledger_fold_window(const gamma_gx_audit_ledger_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_4[idx_b];
    h = gamma_gx_audit_ledger_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x54BD048Fu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t gamma_gx_burst_shaper_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_burst_shaper_reset(gamma_gx_burst_shaper_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x7C91EFBBu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_5[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_burst_shaper_step(gamma_gx_burst_shaper_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_5[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_8[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x36DAE98Du;
      acc = gamma_gx_burst_shaper_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_burst_shaper_rotl(acc ^ 0x7C91EFBBu, 11u);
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

static int gamma_gx_burst_shaper_rebalance(gamma_gx_burst_shaper_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_8[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_burst_shaper_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_burst_shaper_fold_window(const gamma_gx_burst_shaper_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_5[idx_b];
    h = gamma_gx_burst_shaper_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x7C91EFBBu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t gamma_gx_drain_tracker_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_drain_tracker_reset(gamma_gx_drain_tracker_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xA466DAE9u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_6[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_drain_tracker_step(gamma_gx_drain_tracker_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_6[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_9[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x0F01015Du;
      acc = gamma_gx_drain_tracker_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_drain_tracker_rotl(acc ^ 0xA466DAE9u, 11u);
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

static int gamma_gx_drain_tracker_rebalance(gamma_gx_drain_tracker_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_9[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_drain_tracker_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_drain_tracker_fold_window(const gamma_gx_drain_tracker_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_6[idx_b];
    h = gamma_gx_drain_tracker_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xA466DAE9u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t gamma_gx_lane_arbiter_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_lane_arbiter_reset(gamma_gx_lane_arbiter_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xCC3BC615u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_7[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_lane_arbiter_step(gamma_gx_lane_arbiter_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_7[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_0[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x1977B8EFu;
      acc = gamma_gx_lane_arbiter_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_lane_arbiter_rotl(acc ^ 0xCC3BC615u, 11u);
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

static int gamma_gx_lane_arbiter_rebalance(gamma_gx_lane_arbiter_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_0[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_lane_arbiter_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_lane_arbiter_fold_window(const gamma_gx_lane_arbiter_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_7[idx_b];
    h = gamma_gx_lane_arbiter_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xCC3BC615u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t gamma_gx_quorum_gate_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void gamma_gx_quorum_gate_reset(gamma_gx_quorum_gate_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x43BA879Du ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_gamma_gx_mix_tbl_0[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t gamma_gx_quorum_gate_step(gamma_gx_quorum_gate_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_gamma_gx_mix_tbl_0[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_gamma_gx_mix_tbl_3[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xA66AE011u;
      acc = gamma_gx_quorum_gate_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = gamma_gx_quorum_gate_rotl(acc ^ 0x43BA879Du, 11u);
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

static int gamma_gx_quorum_gate_rebalance(gamma_gx_quorum_gate_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_gamma_gx_mix_tbl_3[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= gamma_gx_quorum_gate_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t gamma_gx_quorum_gate_fold_window(const gamma_gx_quorum_gate_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_gamma_gx_mix_tbl_0[idx_b];
    h = gamma_gx_quorum_gate_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x43BA879Du) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

uint32_t gamma_gx_runtime_selftest_digest(uint32_t seed_in) {
  uint8_t sample[8];
  uint32_t acc = seed_in ^ 0x5A5AA5A5u;
  uint32_t cred = 0u;
  size_t k;
  for (k = 0u; k < sizeof(sample); ++k) {
    sample[k] = (uint8_t)((seed_in >> ((k & 3u) * 8u)) ^ (uint32_t)(k * 19u));
  }
  {
    gamma_gx_slab_arena_ctx_t st;
    gamma_gx_slab_arena_reset(&st, 16u + (uint32_t)0u, 64u + (uint32_t)(0u * 8u));
    acc ^= gamma_gx_slab_arena_step(&st, sample, sizeof(sample), (uint32_t)0u);
    if (gamma_gx_slab_arena_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_slab_arena_fold_window(&st, 0u, 7u);
  }
  {
    gamma_gx_wfq_sched_ctx_t st;
    gamma_gx_wfq_sched_reset(&st, 16u + (uint32_t)1u, 64u + (uint32_t)(1u * 8u));
    acc ^= gamma_gx_wfq_sched_step(&st, sample, sizeof(sample), (uint32_t)1u);
    if (gamma_gx_wfq_sched_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_wfq_sched_fold_window(&st, 0u, 7u);
  }
  {
    gamma_gx_rtt_ewma_ctx_t st;
    gamma_gx_rtt_ewma_reset(&st, 16u + (uint32_t)2u, 64u + (uint32_t)(2u * 8u));
    acc ^= gamma_gx_rtt_ewma_step(&st, sample, sizeof(sample), (uint32_t)2u);
    if (gamma_gx_rtt_ewma_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_rtt_ewma_fold_window(&st, 0u, 7u);
  }
  {
    gamma_gx_checksum_fold_ctx_t st;
    gamma_gx_checksum_fold_reset(&st, 16u + (uint32_t)3u, 64u + (uint32_t)(3u * 8u));
    acc ^= gamma_gx_checksum_fold_step(&st, sample, sizeof(sample), (uint32_t)3u);
    if (gamma_gx_checksum_fold_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_checksum_fold_fold_window(&st, 0u, 7u);
  }
  {
    gamma_gx_hdr_cursor_ctx_t st;
    gamma_gx_hdr_cursor_reset(&st, 16u + (uint32_t)4u, 64u + (uint32_t)(4u * 8u));
    acc ^= gamma_gx_hdr_cursor_step(&st, sample, sizeof(sample), (uint32_t)4u);
    if (gamma_gx_hdr_cursor_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_hdr_cursor_fold_window(&st, 0u, 7u);
  }
  {
    gamma_gx_stream_quota_ctx_t st;
    gamma_gx_stream_quota_reset(&st, 16u + (uint32_t)5u, 64u + (uint32_t)(5u * 8u));
    acc ^= gamma_gx_stream_quota_step(&st, sample, sizeof(sample), (uint32_t)5u);
    if (gamma_gx_stream_quota_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_stream_quota_fold_window(&st, 0u, 7u);
  }
  {
    gamma_gx_token_fsm_ctx_t st;
    gamma_gx_token_fsm_reset(&st, 16u + (uint32_t)6u, 64u + (uint32_t)(6u * 8u));
    acc ^= gamma_gx_token_fsm_step(&st, sample, sizeof(sample), (uint32_t)6u);
    if (gamma_gx_token_fsm_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_token_fsm_fold_window(&st, 0u, 7u);
  }
  {
    gamma_gx_credit_win_ctx_t st;
    gamma_gx_credit_win_reset(&st, 16u + (uint32_t)7u, 64u + (uint32_t)(7u * 8u));
    acc ^= gamma_gx_credit_win_step(&st, sample, sizeof(sample), (uint32_t)7u);
    if (gamma_gx_credit_win_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_credit_win_fold_window(&st, 0u, 7u);
  }
  {
    gamma_gx_hist_ring_ctx_t st;
    gamma_gx_hist_ring_reset(&st, 16u + (uint32_t)8u, 64u + (uint32_t)(8u * 8u));
    acc ^= gamma_gx_hist_ring_step(&st, sample, sizeof(sample), (uint32_t)8u);
    if (gamma_gx_hist_ring_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_hist_ring_fold_window(&st, 0u, 7u);
  }
  {
    gamma_gx_lease_map_ctx_t st;
    gamma_gx_lease_map_reset(&st, 16u + (uint32_t)9u, 64u + (uint32_t)(9u * 8u));
    acc ^= gamma_gx_lease_map_step(&st, sample, sizeof(sample), (uint32_t)9u);
    if (gamma_gx_lease_map_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_lease_map_fold_window(&st, 0u, 7u);
  }
  {
    gamma_gx_iov_packer_ctx_t st;
    gamma_gx_iov_packer_reset(&st, 16u + (uint32_t)10u, 64u + (uint32_t)(10u * 8u));
    acc ^= gamma_gx_iov_packer_step(&st, sample, sizeof(sample), (uint32_t)10u);
    if (gamma_gx_iov_packer_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_iov_packer_fold_window(&st, 0u, 7u);
  }
  {
    gamma_gx_backpressure_ema_ctx_t st;
    gamma_gx_backpressure_ema_reset(&st, 16u + (uint32_t)11u, 64u + (uint32_t)(11u * 8u));
    acc ^= gamma_gx_backpressure_ema_step(&st, sample, sizeof(sample), (uint32_t)11u);
    if (gamma_gx_backpressure_ema_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_backpressure_ema_fold_window(&st, 0u, 7u);
  }
  {
    gamma_gx_frame_pacing_ctx_t st;
    gamma_gx_frame_pacing_reset(&st, 16u + (uint32_t)12u, 64u + (uint32_t)(12u * 8u));
    acc ^= gamma_gx_frame_pacing_step(&st, sample, sizeof(sample), (uint32_t)12u);
    if (gamma_gx_frame_pacing_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_frame_pacing_fold_window(&st, 0u, 7u);
  }
  {
    gamma_gx_epoch_window_ctx_t st;
    gamma_gx_epoch_window_reset(&st, 16u + (uint32_t)13u, 64u + (uint32_t)(13u * 8u));
    acc ^= gamma_gx_epoch_window_step(&st, sample, sizeof(sample), (uint32_t)13u);
    if (gamma_gx_epoch_window_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_epoch_window_fold_window(&st, 0u, 7u);
  }
  {
    gamma_gx_audit_ledger_ctx_t st;
    gamma_gx_audit_ledger_reset(&st, 16u + (uint32_t)14u, 64u + (uint32_t)(14u * 8u));
    acc ^= gamma_gx_audit_ledger_step(&st, sample, sizeof(sample), (uint32_t)14u);
    if (gamma_gx_audit_ledger_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_audit_ledger_fold_window(&st, 0u, 7u);
  }
  {
    gamma_gx_burst_shaper_ctx_t st;
    gamma_gx_burst_shaper_reset(&st, 16u + (uint32_t)15u, 64u + (uint32_t)(15u * 8u));
    acc ^= gamma_gx_burst_shaper_step(&st, sample, sizeof(sample), (uint32_t)15u);
    if (gamma_gx_burst_shaper_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_burst_shaper_fold_window(&st, 0u, 7u);
  }
  {
    gamma_gx_drain_tracker_ctx_t st;
    gamma_gx_drain_tracker_reset(&st, 16u + (uint32_t)16u, 64u + (uint32_t)(16u * 8u));
    acc ^= gamma_gx_drain_tracker_step(&st, sample, sizeof(sample), (uint32_t)16u);
    if (gamma_gx_drain_tracker_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_drain_tracker_fold_window(&st, 0u, 7u);
  }
  {
    gamma_gx_lane_arbiter_ctx_t st;
    gamma_gx_lane_arbiter_reset(&st, 16u + (uint32_t)17u, 64u + (uint32_t)(17u * 8u));
    acc ^= gamma_gx_lane_arbiter_step(&st, sample, sizeof(sample), (uint32_t)17u);
    if (gamma_gx_lane_arbiter_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_lane_arbiter_fold_window(&st, 0u, 7u);
  }
  {
    gamma_gx_congestion_pid_ctx_t st;
    gamma_gx_congestion_pid_reset(&st, 16u + (uint32_t)18u, 64u + (uint32_t)(18u * 8u));
    acc ^= gamma_gx_congestion_pid_step(&st, sample, sizeof(sample), (uint32_t)18u);
    if (gamma_gx_congestion_pid_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_congestion_pid_fold_window(&st, 0u, 7u);
  }
  {
    gamma_gx_splice_window_ctx_t st;
    gamma_gx_splice_window_reset(&st, 16u + (uint32_t)19u, 64u + (uint32_t)(19u * 8u));
    acc ^= gamma_gx_splice_window_step(&st, sample, sizeof(sample), (uint32_t)19u);
    if (gamma_gx_splice_window_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_splice_window_fold_window(&st, 0u, 7u);
  }
  {
    gamma_gx_quorum_gate_ctx_t st;
    gamma_gx_quorum_gate_reset(&st, 16u + (uint32_t)20u, 64u + (uint32_t)(20u * 8u));
    acc ^= gamma_gx_quorum_gate_step(&st, sample, sizeof(sample), (uint32_t)20u);
    if (gamma_gx_quorum_gate_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= gamma_gx_quorum_gate_fold_window(&st, 0u, 7u);
  }
  return acc;
}


int gamma_bridge_format_epoch_hex(uint32_t hop_seq,
                                  uint8_t bridge_trace_mode,
                                  uint8_t out_hex[8]) {
  uint32_t word;
  if (!out_hex || hop_seq == 0u || bridge_trace_mode < 1u || bridge_trace_mode > 3u) {
    return -1;
  }
  word = gamma_gx_pack_seq_word(hop_seq, bridge_trace_mode);
  gamma_gx_encode_hex8_ascii(word, out_hex);
  return 0;
}

int gamma_bridge_admit_policy(const h2_wire_policy_t *pol, uint32_t deploy_tier) {
  (void)deploy_tier;
  if (!pol || !h2_shared_policy_basic_valid(pol)) {
    return -1;
  }
  if (gamma_bridge_hop_wire_bytes(pol->bridge_trace_mode) == 0u) {
    return -1;
  }
  return gamma_gx_dual_scratch_gate(pol) ? 0 : -1;
}
