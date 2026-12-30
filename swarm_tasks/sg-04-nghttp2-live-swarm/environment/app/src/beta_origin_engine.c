#include "beta_origin_engine.h"
#include <string.h>

static const char *const k_beta_domain_schedule[4] = {
  "beta-origin-v4",
  "beta-origin-v4-q2k",
  "beta-origin-v4-ack",
  "beta-origin-v4-ack-q2k"
};

static uint64_t beta_bx_fnv1a64_feed(uint64_t h, const uint8_t *buf, size_t n) {
  size_t i;
  for (i = 0u; i < n; ++i) {
    h ^= (uint64_t)buf[i];
    h *= 0x100000001b3ULL;
  }
  return h;
}

static int beta_bx_parse_hex8_u32(const uint8_t *p, uint32_t *out_val) {
  uint32_t v = 0u;
  size_t i;
  if (!p || !out_val) {
    return 0;
  }
  for (i = 0u; i < 8u; ++i) {
    uint8_t c = p[i];
    uint32_t nib;
    if (c >= (uint8_t)'0' && c <= (uint8_t)'9') {
      nib = (uint32_t)(c - (uint8_t)'0');
    } else if (c >= (uint8_t)'a' && c <= (uint8_t)'f') {
      nib = 10u + (uint32_t)(c - (uint8_t)'a');
    } else {
      return 0;
    }
    v = (v << 4) | nib;
  }
  *out_val = v;
  return 1;
}

static const uint32_t k_beta_bx_mix_tbl_0[32] = {
  0x0E82394Au, 0x88988355u, 0x1882E9EDu, 0x0A01371Eu,
  0x4E59C0A6u, 0xE3710A02u, 0x2D86D147u, 0x31C56BE8u,
  0xC106B0F7u, 0x2F491C49u, 0x55E931A2u, 0x4F81BED0u,
  0x402524CCu, 0xC60B16ACu, 0x17D738E8u, 0x483EF7DDu,
  0x330EFC7Au, 0xE74CC900u, 0xA47236E7u, 0x2DE6220Cu,
  0xD9B4A806u, 0x5C80EB0Eu, 0x85EFA3DBu, 0xD1269339u,
  0x7F7EA62Cu, 0x76C79CAFu, 0x4EF4580Fu, 0x2118A809u,
  0xE2E1C0C4u, 0x377E5342u, 0x976957DEu, 0xCD453957u
};

static const uint32_t k_beta_bx_mix_tbl_1[32] = {
  0x016E6F5Fu, 0x68105F93u, 0xB1672163u, 0x13D53CB2u,
  0xD9C2E90Au, 0x3C25429Du, 0xC4164553u, 0xCA969605u,
  0xC7DB9DB1u, 0x7506FF95u, 0xB59709A8u, 0x07F3D9DDu,
  0xB2B9F808u, 0x8D94762Eu, 0x4238238Bu, 0xEE221BFFu,
  0xEB90788Cu, 0xDF450ED2u, 0x9DF1482Eu, 0xA0DA6930u,
  0x4ED780D5u, 0xE9A5EF05u, 0xE518F164u, 0x2BD08D46u,
  0x897923ADu, 0xA688FF29u, 0xB4BC49C8u, 0x32F9D9FEu,
  0x5CBBACDCu, 0xBEC8EA56u, 0x0B5A8C6Cu, 0xBDAC4F47u
};

static const uint32_t k_beta_bx_mix_tbl_2[32] = {
  0xB4E5C597u, 0x928AE912u, 0xCC747547u, 0x30F95AB5u,
  0x0BEC0F39u, 0xEEECEC3Eu, 0xC77C2DD8u, 0x4984EF33u,
  0x0D886305u, 0x7826A5FFu, 0x00DD186Cu, 0x20D77608u,
  0xD9CD78D2u, 0xFF1C8673u, 0x6E59BF1Fu, 0xCDB0B232u,
  0x89CDD804u, 0xD5F9A8A8u, 0xEDF7C90Fu, 0x047E2040u,
  0xCB15E9E2u, 0x355F3168u, 0xC568728Eu, 0x3A1E2F5Au,
  0x155DC913u, 0xBD72A98Au, 0x000E8214u, 0x7F8B5026u,
  0xD032B4E0u, 0x0511B9E1u, 0xAF2B210Cu, 0x67CBA309u
};

static const uint32_t k_beta_bx_mix_tbl_3[32] = {
  0x23A77B0Du, 0x5FE8A584u, 0xB21B6469u, 0x2402790Eu,
  0xACED1396u, 0x00EC0E7Bu, 0x4EB97C97u, 0x73BC7F9Au,
  0x2AF193E0u, 0x44745394u, 0xCFF1D910u, 0xB5B5495Du,
  0x5C3B4CC1u, 0xD4B2C5EAu, 0xE6C89A92u, 0xA58B526Fu,
  0x1BC4D527u, 0x180302FDu, 0x644F4AA4u, 0xA4D5D965u,
  0xDD2F4080u, 0x15177F31u, 0xAD049B06u, 0x8107BCBCu,
  0xB897BDE7u, 0x4436C310u, 0x36A383C3u, 0x436DF922u,
  0xA12715E5u, 0xE28AC9B2u, 0x03B3DCE1u, 0x3B512B96u
};

static const uint32_t k_beta_bx_mix_tbl_4[32] = {
  0x883AE083u, 0x5D4F4D2Cu, 0xBB7BDBBAu, 0xD942B5E8u,
  0x0D9CA50Eu, 0xE21EDA12u, 0xBC3EDA29u, 0xB7614E6Cu,
  0x0086C43Du, 0x1355F7CBu, 0xD9569556u, 0xBB83C2ACu,
  0x860B9316u, 0xCC311F3Cu, 0xEDDCCE7Cu, 0x553AA185u,
  0x04F2921Bu, 0xEB1F2CA9u, 0xD04B7C5Du, 0xBE3CC479u,
  0xED24ADE7u, 0xEDD9A9FDu, 0xCC5A03EBu, 0x96DE9500u,
  0xDFAF1552u, 0x379EC0AEu, 0x3EC3F354u, 0xFB4D56B4u,
  0x8E9A1F78u, 0x157BFA0Cu, 0x65013026u, 0xE1393284u
};

static const uint32_t k_beta_bx_mix_tbl_5[32] = {
  0xBD49599Eu, 0x64F81B99u, 0x28AD631Du, 0x34CDD7E6u,
  0xE5B64355u, 0xB9C9015Du, 0x4F31E119u, 0x40AC3DE8u,
  0xDA84B023u, 0x17D42231u, 0xA2FCE791u, 0x46E3475Au,
  0xBC03630Du, 0x2F1CDE96u, 0x05D7B716u, 0xF45185BCu,
  0x3CD30F4Au, 0x650A96BDu, 0xBCF88D24u, 0x7D42FB26u,
  0x633B075Cu, 0xFC03B566u, 0xE77865AEu, 0x2092D350u,
  0x39EBF01Fu, 0x54E0DD69u, 0xC6D4DC78u, 0x9BEFCC29u,
  0x5AE76CBBu, 0x0B1C6FEDu, 0x925DA232u, 0xA2DF243Fu
};

static const uint32_t k_beta_bx_mix_tbl_6[32] = {
  0xA610AC56u, 0xCCB41BD1u, 0x47D0FA37u, 0x620023A8u,
  0x4671F6E9u, 0x90B87BE1u, 0x10B91D50u, 0x80D1F351u,
  0x1F142B4Fu, 0x1103307Fu, 0x57B34772u, 0x1C0B8060u,
  0xB9EAC172u, 0x2C3FD56Au, 0xDD9E1688u, 0x5568E37Fu,
  0x4E8C4997u, 0x9AFBBECEu, 0x39E309B0u, 0xB8DD6EF6u,
  0xB1CEC55Eu, 0xC806719Eu, 0xC8B311A1u, 0x8886F2AAu,
  0xA0A76616u, 0x5AC81382u, 0x6F95DD67u, 0xF8DDDBCFu,
  0x62DD47DCu, 0x4094B3B9u, 0x422A64BDu, 0x967F0CE3u
};

static const uint32_t k_beta_bx_mix_tbl_7[32] = {
  0xD7B5629Au, 0x12FD871Fu, 0x739C5351u, 0xDEE72496u,
  0x1265C043u, 0x0B5A1A57u, 0xF37D9EACu, 0x850E3550u,
  0xEC70A285u, 0x37659463u, 0xFA011710u, 0x0B999445u,
  0xE82D78DCu, 0xF4D2C581u, 0xF905A1F5u, 0x491C7118u,
  0x0585B382u, 0x37D520FEu, 0xDB1F906Cu, 0x81BE68A1u,
  0xD63F4B3Bu, 0x56A20BA9u, 0xF562579Fu, 0xDBC7DCBFu,
  0x3E5C82EAu, 0x0825B788u, 0x84284DEBu, 0xE50232B5u,
  0xF5828F1Eu, 0xD9E47178u, 0xE62D8C32u, 0x60506867u
};

static const uint32_t k_beta_bx_mix_tbl_8[32] = {
  0x64E78731u, 0x2013DFE7u, 0xB7D0AF51u, 0xFD104178u,
  0xF0733B1Eu, 0x988D60D8u, 0x4FCBB1E0u, 0x366061D3u,
  0x2663A101u, 0x556C944Eu, 0xFC6572D5u, 0x5CCDFF8Eu,
  0x51AED37Fu, 0x46D4B759u, 0xB090F3CBu, 0xD28DFA0Fu,
  0xB8F222E4u, 0xD4098659u, 0x6D185929u, 0x17FFDD33u,
  0x63B843C6u, 0x9619D818u, 0x167A8BD2u, 0x3538DC1Au,
  0x0DD1A81Au, 0xBC7F08F1u, 0x112027AAu, 0x5542E8F4u,
  0x2F87E5B9u, 0x66C6E08Bu, 0x17B9E4D5u, 0x0CC2C724u
};

static const uint32_t k_beta_bx_mix_tbl_9[32] = {
  0xF40C9FE5u, 0xA5C92493u, 0x3BFEE33Fu, 0x2C66983Fu,
  0xB0DCEA86u, 0xBF9272C2u, 0x71F597B4u, 0xD2CC03EDu,
  0xB9CAF9D8u, 0x73F6C6CEu, 0x8FE6EB12u, 0x49224554u,
  0xFD89BEFFu, 0xD376532Eu, 0x1431478Cu, 0x03988B1Cu,
  0x3243BF5Cu, 0x5B3FE80Eu, 0x52711F22u, 0xB9A56B44u,
  0x89C96029u, 0x9E91B061u, 0xC354716Cu, 0x705E27D8u,
  0x3411913Du, 0x5AE305C4u, 0x9106DF12u, 0xBC3E1A14u,
  0xBC9DFF09u, 0x1E88C0E1u, 0x0B9619C0u, 0x9ADB1CD7u
};

static inline uint32_t beta_bx_slab_arena_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_slab_arena_reset(beta_bx_slab_arena_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x16180339u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_0[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_slab_arena_step(beta_bx_slab_arena_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_0[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_3[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xD4AAAD0Du;
      acc = beta_bx_slab_arena_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_slab_arena_rotl(acc ^ 0x16180339u, 11u);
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

static int beta_bx_slab_arena_rebalance(beta_bx_slab_arena_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_3[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_slab_arena_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_slab_arena_fold_window(const beta_bx_slab_arena_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_0[idx_b];
    h = beta_bx_slab_arena_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x16180339u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t beta_bx_wfq_sched_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_wfq_sched_reset(beta_bx_wfq_sched_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x3DECEE67u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_1[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_wfq_sched_step(beta_bx_wfq_sched_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_1[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_4[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xCF1116DFu;
      acc = beta_bx_wfq_sched_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_wfq_sched_rotl(acc ^ 0x3DECEE67u, 11u);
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

static int beta_bx_wfq_sched_rebalance(beta_bx_wfq_sched_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_4[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_wfq_sched_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_wfq_sched_fold_window(const beta_bx_wfq_sched_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_1[idx_b];
    h = beta_bx_wfq_sched_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x3DECEE67u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t beta_bx_rtt_ewma_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_rtt_ewma_reset(beta_bx_rtt_ewma_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x65C1D993u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_2[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_rtt_ewma_step(beta_bx_rtt_ewma_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_2[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_5[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xF9477EAFu;
      acc = beta_bx_rtt_ewma_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_rtt_ewma_rotl(acc ^ 0x65C1D993u, 11u);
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

static int beta_bx_rtt_ewma_rebalance(beta_bx_rtt_ewma_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_5[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_rtt_ewma_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_rtt_ewma_fold_window(const beta_bx_rtt_ewma_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_2[idx_b];
    h = beta_bx_rtt_ewma_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x65C1D993u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t beta_bx_checksum_fold_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_checksum_fold_reset(beta_bx_checksum_fold_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x8D96C4C1u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_3[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_checksum_fold_step(beta_bx_checksum_fold_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_3[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_6[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x13ADE671u;
      acc = beta_bx_checksum_fold_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_checksum_fold_rotl(acc ^ 0x8D96C4C1u, 11u);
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

static int beta_bx_checksum_fold_rebalance(beta_bx_checksum_fold_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_6[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_checksum_fold_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_checksum_fold_fold_window(const beta_bx_checksum_fold_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_3[idx_b];
    h = beta_bx_checksum_fold_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x8D96C4C1u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t beta_bx_hdr_cursor_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_hdr_cursor_reset(beta_bx_hdr_cursor_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xB56BAFEDu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_4[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_hdr_cursor_step(beta_bx_hdr_cursor_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_4[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_7[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x0A144FC1u;
      acc = beta_bx_hdr_cursor_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_hdr_cursor_rotl(acc ^ 0xB56BAFEDu, 11u);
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

static int beta_bx_hdr_cursor_rebalance(beta_bx_hdr_cursor_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_7[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_hdr_cursor_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_hdr_cursor_fold_window(const beta_bx_hdr_cursor_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_4[idx_b];
    h = beta_bx_hdr_cursor_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xB56BAFEDu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t beta_bx_stream_quota_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_stream_quota_reset(beta_bx_stream_quota_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xDD409B1Bu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_5[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_stream_quota_step(beta_bx_stream_quota_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_5[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_8[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x247AB793u;
      acc = beta_bx_stream_quota_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_stream_quota_rotl(acc ^ 0xDD409B1Bu, 11u);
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

static int beta_bx_stream_quota_rebalance(beta_bx_stream_quota_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_8[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_stream_quota_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_stream_quota_fold_window(const beta_bx_stream_quota_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_5[idx_b];
    h = beta_bx_stream_quota_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xDD409B1Bu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t beta_bx_congestion_pid_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_congestion_pid_reset(beta_bx_congestion_pid_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xE3108C63u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_8[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_congestion_pid_step(beta_bx_congestion_pid_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_8[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_1[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x42DDFB9Fu;
      acc = beta_bx_congestion_pid_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_congestion_pid_rotl(acc ^ 0xE3108C63u, 11u);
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

static int beta_bx_congestion_pid_rebalance(beta_bx_congestion_pid_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_1[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_congestion_pid_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_congestion_pid_fold_window(const beta_bx_congestion_pid_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_8[idx_b];
    h = beta_bx_congestion_pid_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xE3108C63u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}


uint32_t beta_origin_conn_arena_kib(void) {
  return 496u;
}

size_t beta_origin_index_guard_bytes(void) {
  return 16u;
}

const char *beta_origin_domain_label(const h2_wire_policy_t *pol) {
  uint32_t idx = 0u;
  if (pol) {
    if (pol->hpack_min_evict_ack != 0u) {
      idx |= 2u;
    }
    if (pol->extpri_quantum_bytes == 2048u) {
      idx |= 1u;
    }
  }
  return k_beta_domain_schedule[idx & 3u];
}

static int beta_bx_token_check_epoch(const uint8_t *ep_val,
                                     size_t ep_len,
                                     uint8_t ep_flags,
                                     uint8_t trace_mode) {
  uint32_t word = 0u;
  uint32_t exp_nib;
  if (!ep_val || ep_len != 8u) {
    return 0;
  }
  if ((ep_flags & NGHTTP2_NV_FLAG_NO_INDEX) == 0u) {
    return 0;
  }
  if (!beta_bx_parse_hex8_u32(ep_val, &word)) {
    return 0;
  }
  if ((word >> 4) == 0u) {
    return 0;
  }
  exp_nib = ((uint32_t)trace_mode & 0x7u) ^ 0x5u;
  return ((word & 0xFu) == exp_nib) ? 1 : 0;
}

static inline uint32_t beta_bx_token_fsm_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_token_fsm_reset(beta_bx_token_fsm_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x05158647u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_6[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_token_fsm_step(beta_bx_token_fsm_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_6[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_9[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x5EA11F63u;
      acc = beta_bx_token_fsm_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_token_fsm_rotl(acc ^ 0x05158647u, 11u);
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

static int beta_bx_token_fsm_rebalance(beta_bx_token_fsm_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_9[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_token_fsm_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_token_fsm_fold_window(const beta_bx_token_fsm_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_6[idx_b];
    h = beta_bx_token_fsm_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x05158647u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t beta_bx_credit_win_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_credit_win_reset(beta_bx_credit_win_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x2CEA7175u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_7[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_credit_win_step(beta_bx_credit_win_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_7[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_0[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x49178735u;
      acc = beta_bx_credit_win_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_credit_win_rotl(acc ^ 0x2CEA7175u, 11u);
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

static int beta_bx_credit_win_rebalance(beta_bx_credit_win_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_0[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_credit_win_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_credit_win_fold_window(const beta_bx_credit_win_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_7[idx_b];
    h = beta_bx_credit_win_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x2CEA7175u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t beta_bx_hist_ring_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_hist_ring_reset(beta_bx_hist_ring_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x54BF5CA1u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_8[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_hist_ring_step(beta_bx_hist_ring_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_8[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_1[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x637DE885u;
      acc = beta_bx_hist_ring_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_hist_ring_rotl(acc ^ 0x54BF5CA1u, 11u);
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

static int beta_bx_hist_ring_rebalance(beta_bx_hist_ring_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_1[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_hist_ring_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_hist_ring_fold_window(const beta_bx_hist_ring_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_8[idx_b];
    h = beta_bx_hist_ring_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x54BF5CA1u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t beta_bx_lease_map_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_lease_map_reset(beta_bx_lease_map_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x7C9447CFu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_9[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_lease_map_step(beta_bx_lease_map_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_9[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_2[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x9DA45057u;
      acc = beta_bx_lease_map_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_lease_map_rotl(acc ^ 0x7C9447CFu, 11u);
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

static int beta_bx_lease_map_rebalance(beta_bx_lease_map_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_2[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_lease_map_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_lease_map_fold_window(const beta_bx_lease_map_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_9[idx_b];
    h = beta_bx_lease_map_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x7C9447CFu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t beta_bx_iov_packer_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_iov_packer_reset(beta_bx_iov_packer_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xA46932FBu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_0[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_iov_packer_step(beta_bx_iov_packer_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_0[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_3[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xB40AB827u;
      acc = beta_bx_iov_packer_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_iov_packer_rotl(acc ^ 0xA46932FBu, 11u);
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

static int beta_bx_iov_packer_rebalance(beta_bx_iov_packer_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_3[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_iov_packer_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_iov_packer_fold_window(const beta_bx_iov_packer_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_0[idx_b];
    h = beta_bx_iov_packer_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xA46932FBu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t beta_bx_backpressure_ema_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_backpressure_ema_reset(beta_bx_backpressure_ema_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xCC3E1E29u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_1[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_backpressure_ema_step(beta_bx_backpressure_ema_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_1[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_4[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xAE7121E9u;
      acc = beta_bx_backpressure_ema_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_backpressure_ema_rotl(acc ^ 0xCC3E1E29u, 11u);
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

static int beta_bx_backpressure_ema_rebalance(beta_bx_backpressure_ema_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_4[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_backpressure_ema_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_backpressure_ema_fold_window(const beta_bx_backpressure_ema_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_1[idx_b];
    h = beta_bx_backpressure_ema_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xCC3E1E29u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t beta_bx_splice_window_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_splice_window_reset(beta_bx_splice_window_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x0AE57791u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_9[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_splice_window_step(beta_bx_splice_window_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_9[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_2[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x7D046361u;
      acc = beta_bx_splice_window_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_splice_window_rotl(acc ^ 0x0AE57791u, 11u);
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

static int beta_bx_splice_window_rebalance(beta_bx_splice_window_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_2[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_splice_window_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_splice_window_fold_window(const beta_bx_splice_window_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_9[idx_b];
    h = beta_bx_splice_window_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x0AE57791u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}


typedef struct beta_bx_canon_req {
  const uint8_t *method;
  size_t         method_len;
  const uint8_t *target;
  size_t         target_len;
  int            host_fallback;
  const uint8_t *path_stem;
  size_t         path_stem_len;
} beta_bx_canon_req_t;

static int beta_bx_lease_extract_req(const nghttp2_nv *nva,
                                     size_t nvlen,
                                     beta_bx_canon_req_t *out) {
  size_t i;
  size_t qpos = 0u;
  const uint8_t *a_val = NULL;
  const uint8_t *h_val = NULL;
  const uint8_t *p_val = NULL;
  size_t a_len = 0u;
  size_t h_len = 0u;
  size_t p_len = 0u;
  if (!nva || !out) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  for (i = 0u; i < nvlen; ++i) {
    if (nva[i].namelen == 7u && memcmp(nva[i].name, ":method", 7u) == 0) {
      out->method = nva[i].value;
      out->method_len = nva[i].valuelen;
    } else if (nva[i].namelen == 10u && memcmp(nva[i].name, ":authority", 10u) == 0) {
      a_val = nva[i].value;
      a_len = nva[i].valuelen;
    } else if (nva[i].namelen == 4u && memcmp(nva[i].name, "host", 4u) == 0) {
      h_val = nva[i].value;
      h_len = nva[i].valuelen;
    } else if (nva[i].namelen == 5u && memcmp(nva[i].name, ":path", 5u) == 0) {
      p_val = nva[i].value;
      p_len = nva[i].valuelen;
    }
  }
  if (a_val && h_val && (a_len != h_len || memcmp(a_val, h_val, a_len) != 0)) {
    return -1;
  }
  if (a_val) {
    out->target = a_val;
    out->target_len = a_len;
    out->host_fallback = 0;
  } else if (h_val) {
    out->target = h_val;
    out->target_len = h_len;
    out->host_fallback = 1;
  }
  if (p_val) {
    while (qpos < p_len && p_val[qpos] != (uint8_t)'?') {
      ++qpos;
    }
    out->path_stem = p_val;
    out->path_stem_len = qpos;
  }
  if (!out->method || out->method_len == 0u ||
      !out->target || out->target_len == 0u ||
      !out->path_stem || out->path_stem_len == 0u) {
    return -1;
  }
  return 0;
}

static void beta_bx_hex16_lower(uint64_t val, uint8_t out[16]) {
  static const char k_hex[16] = {
    '0', '1', '2', '3', '4', '5', '6', '7',
    '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'
  };
  int i;
  for (i = 15; i >= 0; --i) {
    out[i] = (uint8_t)k_hex[val & 0xFu];
    val >>= 4;
  }
}

static inline uint32_t beta_bx_frame_pacing_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_frame_pacing_reset(beta_bx_frame_pacing_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xF4130955u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_2[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_frame_pacing_step(beta_bx_frame_pacing_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_2[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_5[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xD8A789B9u;
      acc = beta_bx_frame_pacing_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_frame_pacing_rotl(acc ^ 0xF4130955u, 11u);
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

static int beta_bx_frame_pacing_rebalance(beta_bx_frame_pacing_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_5[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_frame_pacing_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_frame_pacing_fold_window(const beta_bx_frame_pacing_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_2[idx_b];
    h = beta_bx_frame_pacing_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xF4130955u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t beta_bx_epoch_window_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_epoch_window_reset(beta_bx_epoch_window_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x1BE7F483u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_3[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_epoch_window_step(beta_bx_epoch_window_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_3[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_6[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xF30DF10Bu;
      acc = beta_bx_epoch_window_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_epoch_window_rotl(acc ^ 0x1BE7F483u, 11u);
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

static int beta_bx_epoch_window_rebalance(beta_bx_epoch_window_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_6[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_epoch_window_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_epoch_window_fold_window(const beta_bx_epoch_window_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_3[idx_b];
    h = beta_bx_epoch_window_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x1BE7F483u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t beta_bx_audit_ledger_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_audit_ledger_reset(beta_bx_audit_ledger_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x43BCDFAFu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_4[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_audit_ledger_step(beta_bx_audit_ledger_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_4[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_7[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xED745ADBu;
      acc = beta_bx_audit_ledger_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_audit_ledger_rotl(acc ^ 0x43BCDFAFu, 11u);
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

static int beta_bx_audit_ledger_rebalance(beta_bx_audit_ledger_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_7[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_audit_ledger_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_audit_ledger_fold_window(const beta_bx_audit_ledger_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_4[idx_b];
    h = beta_bx_audit_ledger_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x43BCDFAFu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t beta_bx_burst_shaper_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_burst_shaper_reset(beta_bx_burst_shaper_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x6B91CADDu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_5[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_burst_shaper_step(beta_bx_burst_shaper_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_5[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_8[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x07DAC2ADu;
      acc = beta_bx_burst_shaper_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_burst_shaper_rotl(acc ^ 0x6B91CADDu, 11u);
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

static int beta_bx_burst_shaper_rebalance(beta_bx_burst_shaper_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_8[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_burst_shaper_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_burst_shaper_fold_window(const beta_bx_burst_shaper_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_5[idx_b];
    h = beta_bx_burst_shaper_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x6B91CADDu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t beta_bx_drain_tracker_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_drain_tracker_reset(beta_bx_drain_tracker_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x9366B609u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_6[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_drain_tracker_step(beta_bx_drain_tracker_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_6[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_9[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x3E012A7Du;
      acc = beta_bx_drain_tracker_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_drain_tracker_rotl(acc ^ 0x9366B609u, 11u);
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

static int beta_bx_drain_tracker_rebalance(beta_bx_drain_tracker_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_9[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_drain_tracker_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_drain_tracker_fold_window(const beta_bx_drain_tracker_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_6[idx_b];
    h = beta_bx_drain_tracker_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x9366B609u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t beta_bx_lane_arbiter_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_lane_arbiter_reset(beta_bx_lane_arbiter_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xBB3BA137u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_7[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_lane_arbiter_step(beta_bx_lane_arbiter_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_7[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_0[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x287793CFu;
      acc = beta_bx_lane_arbiter_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_lane_arbiter_rotl(acc ^ 0xBB3BA137u, 11u);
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

static int beta_bx_lane_arbiter_rebalance(beta_bx_lane_arbiter_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_0[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_lane_arbiter_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_lane_arbiter_fold_window(const beta_bx_lane_arbiter_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_7[idx_b];
    h = beta_bx_lane_arbiter_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xBB3BA137u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t beta_bx_quorum_gate_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void beta_bx_quorum_gate_reset(beta_bx_quorum_gate_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x32BA62BDu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_beta_bx_mix_tbl_0[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t beta_bx_quorum_gate_step(beta_bx_quorum_gate_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_beta_bx_mix_tbl_0[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_beta_bx_mix_tbl_3[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x976ACB31u;
      acc = beta_bx_quorum_gate_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = beta_bx_quorum_gate_rotl(acc ^ 0x32BA62BDu, 11u);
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

static int beta_bx_quorum_gate_rebalance(beta_bx_quorum_gate_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_beta_bx_mix_tbl_3[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= beta_bx_quorum_gate_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t beta_bx_quorum_gate_fold_window(const beta_bx_quorum_gate_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_beta_bx_mix_tbl_0[idx_b];
    h = beta_bx_quorum_gate_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x32BA62BDu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

uint32_t beta_bx_runtime_selftest_digest(uint32_t seed_in) {
  uint8_t sample[8];
  uint32_t acc = seed_in ^ 0x5A5AA5A5u;
  uint32_t cred = 0u;
  size_t k;
  for (k = 0u; k < sizeof(sample); ++k) {
    sample[k] = (uint8_t)((seed_in >> ((k & 3u) * 8u)) ^ (uint32_t)(k * 19u));
  }
  {
    beta_bx_slab_arena_ctx_t st;
    beta_bx_slab_arena_reset(&st, 16u + (uint32_t)0u, 64u + (uint32_t)(0u * 8u));
    acc ^= beta_bx_slab_arena_step(&st, sample, sizeof(sample), (uint32_t)0u);
    if (beta_bx_slab_arena_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_slab_arena_fold_window(&st, 0u, 7u);
  }
  {
    beta_bx_wfq_sched_ctx_t st;
    beta_bx_wfq_sched_reset(&st, 16u + (uint32_t)1u, 64u + (uint32_t)(1u * 8u));
    acc ^= beta_bx_wfq_sched_step(&st, sample, sizeof(sample), (uint32_t)1u);
    if (beta_bx_wfq_sched_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_wfq_sched_fold_window(&st, 0u, 7u);
  }
  {
    beta_bx_rtt_ewma_ctx_t st;
    beta_bx_rtt_ewma_reset(&st, 16u + (uint32_t)2u, 64u + (uint32_t)(2u * 8u));
    acc ^= beta_bx_rtt_ewma_step(&st, sample, sizeof(sample), (uint32_t)2u);
    if (beta_bx_rtt_ewma_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_rtt_ewma_fold_window(&st, 0u, 7u);
  }
  {
    beta_bx_checksum_fold_ctx_t st;
    beta_bx_checksum_fold_reset(&st, 16u + (uint32_t)3u, 64u + (uint32_t)(3u * 8u));
    acc ^= beta_bx_checksum_fold_step(&st, sample, sizeof(sample), (uint32_t)3u);
    if (beta_bx_checksum_fold_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_checksum_fold_fold_window(&st, 0u, 7u);
  }
  {
    beta_bx_hdr_cursor_ctx_t st;
    beta_bx_hdr_cursor_reset(&st, 16u + (uint32_t)4u, 64u + (uint32_t)(4u * 8u));
    acc ^= beta_bx_hdr_cursor_step(&st, sample, sizeof(sample), (uint32_t)4u);
    if (beta_bx_hdr_cursor_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_hdr_cursor_fold_window(&st, 0u, 7u);
  }
  {
    beta_bx_stream_quota_ctx_t st;
    beta_bx_stream_quota_reset(&st, 16u + (uint32_t)5u, 64u + (uint32_t)(5u * 8u));
    acc ^= beta_bx_stream_quota_step(&st, sample, sizeof(sample), (uint32_t)5u);
    if (beta_bx_stream_quota_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_stream_quota_fold_window(&st, 0u, 7u);
  }
  {
    beta_bx_token_fsm_ctx_t st;
    beta_bx_token_fsm_reset(&st, 16u + (uint32_t)6u, 64u + (uint32_t)(6u * 8u));
    acc ^= beta_bx_token_fsm_step(&st, sample, sizeof(sample), (uint32_t)6u);
    if (beta_bx_token_fsm_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_token_fsm_fold_window(&st, 0u, 7u);
  }
  {
    beta_bx_credit_win_ctx_t st;
    beta_bx_credit_win_reset(&st, 16u + (uint32_t)7u, 64u + (uint32_t)(7u * 8u));
    acc ^= beta_bx_credit_win_step(&st, sample, sizeof(sample), (uint32_t)7u);
    if (beta_bx_credit_win_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_credit_win_fold_window(&st, 0u, 7u);
  }
  {
    beta_bx_hist_ring_ctx_t st;
    beta_bx_hist_ring_reset(&st, 16u + (uint32_t)8u, 64u + (uint32_t)(8u * 8u));
    acc ^= beta_bx_hist_ring_step(&st, sample, sizeof(sample), (uint32_t)8u);
    if (beta_bx_hist_ring_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_hist_ring_fold_window(&st, 0u, 7u);
  }
  {
    beta_bx_lease_map_ctx_t st;
    beta_bx_lease_map_reset(&st, 16u + (uint32_t)9u, 64u + (uint32_t)(9u * 8u));
    acc ^= beta_bx_lease_map_step(&st, sample, sizeof(sample), (uint32_t)9u);
    if (beta_bx_lease_map_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_lease_map_fold_window(&st, 0u, 7u);
  }
  {
    beta_bx_iov_packer_ctx_t st;
    beta_bx_iov_packer_reset(&st, 16u + (uint32_t)10u, 64u + (uint32_t)(10u * 8u));
    acc ^= beta_bx_iov_packer_step(&st, sample, sizeof(sample), (uint32_t)10u);
    if (beta_bx_iov_packer_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_iov_packer_fold_window(&st, 0u, 7u);
  }
  {
    beta_bx_backpressure_ema_ctx_t st;
    beta_bx_backpressure_ema_reset(&st, 16u + (uint32_t)11u, 64u + (uint32_t)(11u * 8u));
    acc ^= beta_bx_backpressure_ema_step(&st, sample, sizeof(sample), (uint32_t)11u);
    if (beta_bx_backpressure_ema_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_backpressure_ema_fold_window(&st, 0u, 7u);
  }
  {
    beta_bx_frame_pacing_ctx_t st;
    beta_bx_frame_pacing_reset(&st, 16u + (uint32_t)12u, 64u + (uint32_t)(12u * 8u));
    acc ^= beta_bx_frame_pacing_step(&st, sample, sizeof(sample), (uint32_t)12u);
    if (beta_bx_frame_pacing_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_frame_pacing_fold_window(&st, 0u, 7u);
  }
  {
    beta_bx_epoch_window_ctx_t st;
    beta_bx_epoch_window_reset(&st, 16u + (uint32_t)13u, 64u + (uint32_t)(13u * 8u));
    acc ^= beta_bx_epoch_window_step(&st, sample, sizeof(sample), (uint32_t)13u);
    if (beta_bx_epoch_window_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_epoch_window_fold_window(&st, 0u, 7u);
  }
  {
    beta_bx_audit_ledger_ctx_t st;
    beta_bx_audit_ledger_reset(&st, 16u + (uint32_t)14u, 64u + (uint32_t)(14u * 8u));
    acc ^= beta_bx_audit_ledger_step(&st, sample, sizeof(sample), (uint32_t)14u);
    if (beta_bx_audit_ledger_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_audit_ledger_fold_window(&st, 0u, 7u);
  }
  {
    beta_bx_burst_shaper_ctx_t st;
    beta_bx_burst_shaper_reset(&st, 16u + (uint32_t)15u, 64u + (uint32_t)(15u * 8u));
    acc ^= beta_bx_burst_shaper_step(&st, sample, sizeof(sample), (uint32_t)15u);
    if (beta_bx_burst_shaper_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_burst_shaper_fold_window(&st, 0u, 7u);
  }
  {
    beta_bx_drain_tracker_ctx_t st;
    beta_bx_drain_tracker_reset(&st, 16u + (uint32_t)16u, 64u + (uint32_t)(16u * 8u));
    acc ^= beta_bx_drain_tracker_step(&st, sample, sizeof(sample), (uint32_t)16u);
    if (beta_bx_drain_tracker_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_drain_tracker_fold_window(&st, 0u, 7u);
  }
  {
    beta_bx_lane_arbiter_ctx_t st;
    beta_bx_lane_arbiter_reset(&st, 16u + (uint32_t)17u, 64u + (uint32_t)(17u * 8u));
    acc ^= beta_bx_lane_arbiter_step(&st, sample, sizeof(sample), (uint32_t)17u);
    if (beta_bx_lane_arbiter_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_lane_arbiter_fold_window(&st, 0u, 7u);
  }
  {
    beta_bx_congestion_pid_ctx_t st;
    beta_bx_congestion_pid_reset(&st, 16u + (uint32_t)18u, 64u + (uint32_t)(18u * 8u));
    acc ^= beta_bx_congestion_pid_step(&st, sample, sizeof(sample), (uint32_t)18u);
    if (beta_bx_congestion_pid_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_congestion_pid_fold_window(&st, 0u, 7u);
  }
  {
    beta_bx_splice_window_ctx_t st;
    beta_bx_splice_window_reset(&st, 16u + (uint32_t)19u, 64u + (uint32_t)(19u * 8u));
    acc ^= beta_bx_splice_window_step(&st, sample, sizeof(sample), (uint32_t)19u);
    if (beta_bx_splice_window_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_splice_window_fold_window(&st, 0u, 7u);
  }
  {
    beta_bx_quorum_gate_ctx_t st;
    beta_bx_quorum_gate_reset(&st, 16u + (uint32_t)20u, 64u + (uint32_t)(20u * 8u));
    acc ^= beta_bx_quorum_gate_step(&st, sample, sizeof(sample), (uint32_t)20u);
    if (beta_bx_quorum_gate_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= beta_bx_quorum_gate_fold_window(&st, 0u, 7u);
  }
  return acc;
}


int beta_origin_admit_policy(const h2_wire_policy_t *pol, uint32_t deploy_tier) {
  uint64_t arena_bytes;
  (void)deploy_tier;
  if (!pol || !h2_shared_policy_basic_valid(pol)) {
    return -1;
  }
  if (pol->auto_window_update != 0u || pol->pad_boundary_bytes != 8u || pol->pad_empty_data != 0u) {
    return -1;
  }
  if (pol->max_concurrent_streams < 16u || (pol->max_header_list_bytes & 15u) != 0u) {
    return -1;
  }
  arena_bytes = (uint64_t)pol->max_concurrent_streams *
                ((uint64_t)pol->stream_init_window + (uint64_t)pol->hpack_dyn_table_bytes);
  return (arena_bytes <= ((uint64_t)beta_origin_conn_arena_kib() * 1024ULL)) ? 0 : -1;
}

int beta_origin_verify_hop_headers(const h2_wire_policy_t *pol,
                                   const nghttp2_nv *nva,
                                   size_t nvlen) {
  static const char k_mac_val[] = "mac-v4-0123456789abcde";
  static const char k_audit_pfx[] = "audit-v4-mesh-hop-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd-";
  size_t i;
  int hop_ok = 0;
  const uint8_t *ep_val = NULL;
  size_t ep_len = 0u;
  uint8_t ep_flags = 0u;
  const uint8_t *mac_val = NULL;
  size_t mac_len = 0u;
  uint8_t mac_flags = 0u;
  const uint8_t *aud_val = NULL;
  size_t aud_len = 0u;
  uint8_t aud_flags = 0u;

  if (!pol || !nva) {
    return NGHTTP2_ERR_INVALID_ARGUMENT;
  }
  for (i = 0u; i < nvlen; ++i) {
    if (nva[i].namelen == 12u && memcmp(nva[i].name, "x-bridge-hop", 12u) == 0) {
      if (nva[i].valuelen == 8u && memcmp(nva[i].value, "gamma-v4", 8u) == 0) {
        hop_ok = 1;
      } else {
        return NGHTTP2_ERR_HTTP_HEADER;
      }
    } else if (nva[i].namelen == 13u && memcmp(nva[i].name, "x-trace-epoch", 13u) == 0) {
      ep_val = nva[i].value;
      ep_len = nva[i].valuelen;
      ep_flags = nva[i].flags;
    } else if (nva[i].namelen == 9u && memcmp(nva[i].name, "x-hop-mac", 9u) == 0) {
      mac_val = nva[i].value;
      mac_len = nva[i].valuelen;
      mac_flags = nva[i].flags;
    } else if (nva[i].namelen == 14u && memcmp(nva[i].name, "x-bridge-audit", 14u) == 0) {
      aud_val = nva[i].value;
      aud_len = nva[i].valuelen;
      aud_flags = nva[i].flags;
    }
  }
  if (!hop_ok || !beta_bx_token_check_epoch(ep_val, ep_len, ep_flags, pol->bridge_trace_mode)) {
    return NGHTTP2_ERR_HTTP_HEADER;
  }
  if (pol->bridge_trace_mode == 2u) {
    if (!mac_val || mac_len != (sizeof(k_mac_val) - 1u) ||
        (mac_flags & NGHTTP2_NV_FLAG_NO_INDEX) == 0u ||
        memcmp(mac_val, k_mac_val, sizeof(k_mac_val) - 1u) != 0) {
      return NGHTTP2_ERR_HTTP_HEADER;
    }
  } else if (pol->bridge_trace_mode == 3u) {
    beta_bx_canon_req_t req;
    const char *dom;
    uint8_t colon = (uint8_t)':';
    uint64_t h = 0xcbf29ce484222325ULL;
    uint8_t exp_hex[16];
    if (!aud_val || aud_len != 97u ||
        (aud_flags & NGHTTP2_NV_FLAG_NO_INDEX) == 0u ||
        memcmp(aud_val, k_audit_pfx, 81u) != 0) {
      return NGHTTP2_ERR_HTTP_HEADER;
    }
    if (beta_bx_lease_extract_req(nva, nvlen, &req) != 0) {
      return NGHTTP2_ERR_HTTP_HEADER;
    }
    dom = beta_origin_domain_label(pol);
    h = beta_bx_fnv1a64_feed(h, req.method, req.method_len);
    h = beta_bx_fnv1a64_feed(h, &colon, 1u);
    if (req.host_fallback) {
      h = beta_bx_fnv1a64_feed(h, (const uint8_t *)"host=", 5u);
    }
    h = beta_bx_fnv1a64_feed(h, req.target, req.target_len);
    h = beta_bx_fnv1a64_feed(h, &colon, 1u);
    h = beta_bx_fnv1a64_feed(h, req.path_stem, req.path_stem_len);
    h = beta_bx_fnv1a64_feed(h, &colon, 1u);
    h = beta_bx_fnv1a64_feed(h, ep_val, 8u);
    h = beta_bx_fnv1a64_feed(h, &colon, 1u);
    h = beta_bx_fnv1a64_feed(h, (const uint8_t *)dom, strlen(dom));
    beta_bx_hex16_lower(h, exp_hex);
    if (memcmp(aud_val + 81u, exp_hex, 16u) != 0) {
      return NGHTTP2_ERR_HTTP_HEADER;
    }
  }
  return 0;
}
