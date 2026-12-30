#include "cons_ingest_journal.h"
#include <string.h>

static const uint32_t k_cons_ctl_salt[4] = {
  0x00000000u,
  0x9E3779B1u,
  0x3C6EF372u,
  0xA54FF53Au
};

static uint32_t cons_cx_classify_ctl_lane(uint32_t flags) {
  return flags & 0x03u;
}

static const uint32_t k_cons_cx_mix_tbl_0[32] = {
  0x4F4A1E72u, 0xA7E6F306u, 0xDB0B56A6u, 0xA1D53115u,
  0x96A0C345u, 0x7B535E83u, 0xAA58776Fu, 0x616BB6EDu,
  0x96BFD9B9u, 0x17C7090Bu, 0xEB461011u, 0x48CE2FD7u,
  0xF89EE85Cu, 0xEA1F3A30u, 0x7F4F8B61u, 0xA91B0920u,
  0xB47B3BFAu, 0x1E1A98FEu, 0xDE2AB7EDu, 0x08A8F3A2u,
  0xC9A33C13u, 0xEC43D095u, 0x64A57BBAu, 0x3FB48E3Bu,
  0x740B5DB5u, 0x81F64DE9u, 0x6100C995u, 0x244307C0u,
  0xFF95845Cu, 0x5E7C123Du, 0x92CDDB15u, 0xD9BBE4E2u
};

static const uint32_t k_cons_cx_mix_tbl_1[32] = {
  0xC0366897u, 0xB58CE37Bu, 0xA754C60Bu, 0xE4D1AB8Du,
  0x8346FD14u, 0xE3F4FE28u, 0xA37C4F1Du, 0xA8BF036Au,
  0x07E8A526u, 0xB5F7E4AEu, 0x2643B698u, 0x8990C1D4u,
  0x71E47090u, 0x541CF3E5u, 0x5F37C8BAu, 0xC0F8559Au,
  0x67CDD87Au, 0xAF307101u, 0x7390369Au, 0x53969BB7u,
  0x993EDDEEu, 0x95280E81u, 0x14242AFAu, 0x4C3A64AFu,
  0x2965E06Bu, 0xD264201Du, 0xBA712837u, 0x175199C0u,
  0xD50EE393u, 0xD88E1B17u, 0x9DFFADB6u, 0x1EDBB932u
};

static const uint32_t k_cons_cx_mix_tbl_2[32] = {
  0xF51D8C5Fu, 0xE237216Au, 0x57198DC8u, 0xCA669744u,
  0xA6E86F7Au, 0xEF6EE45Bu, 0xF8C8B176u, 0x618519FDu,
  0x4B2BEA63u, 0x35CBA37Eu, 0x364DE8C5u, 0x29021D93u,
  0x09B2991Au, 0x5B948FECu, 0x60150E1Du, 0x59CBB6E6u,
  0xB2A3BDE8u, 0xD1596F0Du, 0x5C2EA162u, 0xFEC1D95Fu,
  0x74F8C9B1u, 0x56589AC8u, 0xED65E0E5u, 0x0C6F5D81u,
  0x30458821u, 0x436F877Fu, 0xE36642A8u, 0xF323D4C5u,
  0xEA932137u, 0x09A70457u, 0x042D0BD6u, 0xCD1E043Du
};

static const uint32_t k_cons_cx_mix_tbl_3[32] = {
  0x625F54E5u, 0x9C8D34DAu, 0x0A9EB332u, 0x5B9A5E3Au,
  0xB99AC8ABu, 0x14FB83EEu, 0x9DBACCFAu, 0x6FF68740u,
  0x120FDEF2u, 0x0F229188u, 0xC08611BAu, 0x9BA8C9A6u,
  0x9E0E9D57u, 0x4C143CFFu, 0x93CD7ABFu, 0x0E86C162u,
  0xE8A01DF2u, 0xF36F6363u, 0xEFE29693u, 0x919179C7u,
  0x67E8AFBAu, 0xB4286547u, 0xB0CB2984u, 0xF89EA661u,
  0xBA075DBBu, 0x01A547E1u, 0xA25DB436u, 0x357ED8EFu,
  0x4DC0A23Du, 0x1B04A9C8u, 0x810DB70Bu, 0x87EEA0BDu
};

static const uint32_t k_cons_cx_mix_tbl_4[32] = {
  0xC972F72Bu, 0x7143D5B6u, 0x071A790Du, 0x66F388BCu,
  0x88FF5EA5u, 0x29D8E7B2u, 0x3A6BA272u, 0xB9FBBCB8u,
  0xB941C811u, 0xC36C965Eu, 0x266A61C6u, 0x670D8613u,
  0xFB377AE3u, 0xEBEE1BF0u, 0x1362D4FDu, 0xD513F713u,
  0xBA7210A6u, 0x5F4779BBu, 0xAEF877D4u, 0x16C22DD1u,
  0x38D44494u, 0x3AD86F89u, 0xDA33075Au, 0x6FF656FEu,
  0x14180D9Du, 0x3AD1DD26u, 0x4FB50765u, 0xAA2DED9Du,
  0x100C7A31u, 0x27AA5F9Eu, 0x1EFA22E7u, 0xCBF46694u
};

static const uint32_t k_cons_cx_mix_tbl_5[32] = {
  0xFC818056u, 0x69C77949u, 0xECF0BD3Fu, 0xA9625BC0u,
  0x3EFA6784u, 0x56D7CD23u, 0xEA7F32C7u, 0xB83BA1ACu,
  0x0310D08Eu, 0x745885FCu, 0xB9237908u, 0x5D4DD02Du,
  0xDB41BA18u, 0xBF406113u, 0xB7FA2927u, 0x07C55FF8u,
  0x1023A660u, 0x63B1527Du, 0x66A40CB3u, 0x77DDCAC6u,
  0x1A8077CBu, 0x1D9E0849u, 0x56AEB5DFu, 0x10D2A97Du,
  0x0E5F2056u, 0x3AD9C9DAu, 0x9F91E694u, 0x70EFF549u,
  0x724ACD49u, 0x093EA842u, 0x9273D06Eu, 0xA52C3BD1u
};

static const uint32_t k_cons_cx_mix_tbl_6[32] = {
  0xE7D8A59Eu, 0xA9E02E21u, 0xBA72BD94u, 0x6D784FA0u,
  0x929EB53Du, 0xE6A69183u, 0x4FBE1BB5u, 0x45359B49u,
  0xF30EEA4Au, 0x21E5F877u, 0x04A369DBu, 0xA1AD1CFBu,
  0x11770911u, 0x4DE48835u, 0x197B6B09u, 0x5610F834u,
  0x50863C7Au, 0xE0C403C4u, 0x67AAC6CBu, 0x4770678Eu,
  0x38096655u, 0x0EFDAFE6u, 0xE356AE43u, 0x735F6E94u,
  0x63406005u, 0x215091E3u, 0x7ED03C3Eu, 0xF979F5E9u,
  0x6B08658Au, 0x423D9520u, 0x1B31C3E1u, 0x086D0807u
};

static const uint32_t k_cons_cx_mix_tbl_7[32] = {
  0x95ED6D62u, 0x3C3EADD8u, 0x6B02599Bu, 0x3DC3438Fu,
  0x817E97ADu, 0x466F91EAu, 0xE7767C90u, 0x63C7C7FAu,
  0xB16BA469u, 0xB4701E08u, 0x02BBB269u, 0x31312756u,
  0x7B9FA24Au, 0xC7E7235Bu, 0x2AD6DD82u, 0x3C76E9C1u,
  0xAD4206C1u, 0xC9648D12u, 0x309AD542u, 0xA2D27B97u,
  0x5614E06Eu, 0x0B754E54u, 0xFD7BAE08u, 0x2E029AFDu,
  0xEB0452A6u, 0xE53772ACu, 0x871A6E06u, 0x374DC9BFu,
  0x6CEDACE1u, 0xA8EFA403u, 0x09202FA9u, 0x53ED7F03u
};

static const uint32_t k_cons_cx_mix_tbl_8[32] = {
  0x251F5089u, 0x3AA48BA4u, 0x639EF70Du, 0x2A4D699Eu,
  0x063EA218u, 0xC14B6E68u, 0xE5B3C638u, 0x6343EC1Au,
  0x7C1EE9FDu, 0xC0381CFBu, 0x78666AC1u, 0x5A0998A2u,
  0x1799B11Bu, 0x69C80AE0u, 0x52E4C82Fu, 0x16859CEFu,
  0xEAC6531Eu, 0x9EAA2652u, 0x86E16D13u, 0x39941F4Eu,
  0xF2256737u, 0x08FA07C8u, 0x50968A86u, 0x472240CDu,
  0xFC4DD1C3u, 0x22BA5CB7u, 0x6C9BE54Au, 0xBC312AE7u,
  0xE0933A90u, 0x31900FFAu, 0x75133162u, 0x3249B4BDu
};

static const uint32_t k_cons_cx_mix_tbl_9[32] = {
  0xB5D4BA0Du, 0x7C0BF87Du, 0xF552C560u, 0x29DC0A2Bu,
  0x5959E69Eu, 0xF84F5DBDu, 0x1659054Eu, 0x18496C4Eu,
  0x43208131u, 0x6F0D8720u, 0xE3F6A4EDu, 0x2116715Cu,
  0xD586A5F1u, 0x790D3AA7u, 0xEE3FE130u, 0xAFE1966Cu,
  0x1D4FB8D5u, 0x0B8D0DA5u, 0xDD86F58Au, 0xDC2D068Du,
  0xDFC7215Au, 0xC8A74E5Eu, 0x152E7385u, 0x3EA47572u,
  0xC54E880Au, 0x37AA166Bu, 0xF96D3121u, 0x5C3911D9u,
  0xE9F9C3F7u, 0x930FE63Eu, 0xCE57AD8Fu, 0x04A5AD5Cu
};

static inline uint32_t cons_cx_slab_arena_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_slab_arena_reset(cons_cx_slab_arena_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xBB67AE85u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_0[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_slab_arena_step(cons_cx_slab_arena_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_0[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_3[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x79D500B1u;
      acc = cons_cx_slab_arena_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_slab_arena_rotl(acc ^ 0xBB67AE85u, 11u);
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

static int cons_cx_slab_arena_rebalance(cons_cx_slab_arena_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_3[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_slab_arena_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_slab_arena_fold_window(const cons_cx_slab_arena_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_0[idx_b];
    h = cons_cx_slab_arena_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xBB67AE85u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t cons_cx_wfq_sched_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_wfq_sched_reset(cons_cx_wfq_sched_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xE33C99B3u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_1[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_wfq_sched_step(cons_cx_wfq_sched_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_1[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_4[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x626EBB63u;
      acc = cons_cx_wfq_sched_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_wfq_sched_rotl(acc ^ 0xE33C99B3u, 11u);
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

static int cons_cx_wfq_sched_rebalance(cons_cx_wfq_sched_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_4[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_wfq_sched_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_wfq_sched_fold_window(const cons_cx_wfq_sched_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_1[idx_b];
    h = cons_cx_wfq_sched_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xE33C99B3u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t cons_cx_rtt_ewma_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_rtt_ewma_reset(cons_cx_rtt_ewma_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x0B1184DFu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_2[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_rtt_ewma_step(cons_cx_rtt_ewma_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_2[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_5[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x5438D313u;
      acc = cons_cx_rtt_ewma_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_rtt_ewma_rotl(acc ^ 0x0B1184DFu, 11u);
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

static int cons_cx_rtt_ewma_rebalance(cons_cx_rtt_ewma_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_5[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_rtt_ewma_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_rtt_ewma_fold_window(const cons_cx_rtt_ewma_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_2[idx_b];
    h = cons_cx_rtt_ewma_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x0B1184DFu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t cons_cx_checksum_fold_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_checksum_fold_reset(cons_cx_checksum_fold_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x32E6700Du ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_3[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_checksum_fold_step(cons_cx_checksum_fold_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_3[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_6[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xBED24BCDu;
      acc = cons_cx_checksum_fold_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_checksum_fold_rotl(acc ^ 0x32E6700Du, 11u);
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

static int cons_cx_checksum_fold_rebalance(cons_cx_checksum_fold_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_6[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_checksum_fold_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_checksum_fold_fold_window(const cons_cx_checksum_fold_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_3[idx_b];
    h = cons_cx_checksum_fold_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x32E6700Du) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t cons_cx_hdr_cursor_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_hdr_cursor_reset(cons_cx_hdr_cursor_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x5ABB5B39u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_4[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_hdr_cursor_step(cons_cx_hdr_cursor_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_4[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_7[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xA76BE27Du;
      acc = cons_cx_hdr_cursor_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_hdr_cursor_rotl(acc ^ 0x5ABB5B39u, 11u);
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

static int cons_cx_hdr_cursor_rebalance(cons_cx_hdr_cursor_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_7[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_hdr_cursor_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_hdr_cursor_fold_window(const cons_cx_hdr_cursor_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_4[idx_b];
    h = cons_cx_hdr_cursor_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x5ABB5B39u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t cons_cx_stream_quota_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_stream_quota_reset(cons_cx_stream_quota_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x82904667u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_5[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_stream_quota_step(cons_cx_stream_quota_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_5[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_8[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x89051A2Fu;
      acc = cons_cx_stream_quota_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_stream_quota_rotl(acc ^ 0x82904667u, 11u);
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

static int cons_cx_stream_quota_rebalance(cons_cx_stream_quota_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_8[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_stream_quota_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_stream_quota_fold_window(const cons_cx_stream_quota_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_5[idx_b];
    h = cons_cx_stream_quota_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x82904667u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t cons_cx_congestion_pid_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_congestion_pid_reset(cons_cx_congestion_pid_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x886037AFu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_8[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_congestion_pid_step(cons_cx_congestion_pid_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_8[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_1[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xEFA25623u;
      acc = cons_cx_congestion_pid_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_congestion_pid_rotl(acc ^ 0x886037AFu, 11u);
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

static int cons_cx_congestion_pid_rebalance(cons_cx_congestion_pid_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_1[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_congestion_pid_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_congestion_pid_fold_window(const cons_cx_congestion_pid_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_8[idx_b];
    h = cons_cx_congestion_pid_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x886037AFu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}


uint32_t cons_journal_dma_rx_reserve(uint32_t max_frame_payload) {
  return 3u * (IPC_WIRE_HDR_BYTES + max_frame_payload) + 1024u;
}

int cons_journal_heartbeat_malformed(uint32_t payload_len, uint32_t flags) {
  return (((flags & CONS_IO_FLAG_HEARTBEAT) != 0u) && (payload_len != 0u)) ? 1 : 0;
}

int cons_journal_is_silent_heartbeat(uint32_t payload_len, uint32_t flags) {
  return (((flags & CONS_IO_FLAG_HEARTBEAT) != 0u) && (payload_len == 0u)) ? 1 : 0;
}

static uint32_t cons_cx_epoch_carry_hb(uint32_t prev_auth,
                                       uint32_t ctl_lane,
                                       uint32_t payload_len) {
  if ((ctl_lane & CONS_IO_FLAG_HEARTBEAT) != 0u && payload_len == 0u) {
    uint32_t rot7 = (prev_auth << 7) | (prev_auth >> 25);
    return rot7 ^ 0xD6E8FEB9u;
  }
  return prev_auth;
}

static inline uint32_t cons_cx_token_fsm_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_token_fsm_reset(cons_cx_token_fsm_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xAA653193u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_6[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_token_fsm_step(cons_cx_token_fsm_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_6[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_9[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xF3DEB2DFu;
      acc = cons_cx_token_fsm_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_token_fsm_rotl(acc ^ 0xAA653193u, 11u);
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

static int cons_cx_token_fsm_rebalance(cons_cx_token_fsm_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_9[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_token_fsm_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_token_fsm_fold_window(const cons_cx_token_fsm_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_6[idx_b];
    h = cons_cx_token_fsm_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xAA653193u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t cons_cx_credit_win_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_credit_win_reset(cons_cx_credit_win_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xD23A1CC1u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_7[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_credit_win_step(cons_cx_credit_win_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_7[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_0[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xE4682A89u;
      acc = cons_cx_credit_win_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_credit_win_rotl(acc ^ 0xD23A1CC1u, 11u);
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

static int cons_cx_credit_win_rebalance(cons_cx_credit_win_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_0[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_credit_win_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_credit_win_fold_window(const cons_cx_credit_win_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_7[idx_b];
    h = cons_cx_credit_win_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xD23A1CC1u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t cons_cx_hist_ring_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_hist_ring_reset(cons_cx_hist_ring_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xFA0F07EDu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_8[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_hist_ring_step(cons_cx_hist_ring_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_8[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_1[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xCE024539u;
      acc = cons_cx_hist_ring_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_hist_ring_rotl(acc ^ 0xFA0F07EDu, 11u);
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

static int cons_cx_hist_ring_rebalance(cons_cx_hist_ring_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_1[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_hist_ring_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_hist_ring_fold_window(const cons_cx_hist_ring_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_8[idx_b];
    h = cons_cx_hist_ring_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xFA0F07EDu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t cons_cx_lease_map_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_lease_map_reset(cons_cx_lease_map_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x21E3F31Bu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_9[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_lease_map_step(cons_cx_lease_map_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_9[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_2[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x30DBFDEBu;
      acc = cons_cx_lease_map_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_lease_map_rotl(acc ^ 0x21E3F31Bu, 11u);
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

static int cons_cx_lease_map_rebalance(cons_cx_lease_map_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_2[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_lease_map_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_lease_map_fold_window(const cons_cx_lease_map_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_9[idx_b];
    h = cons_cx_lease_map_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x21E3F31Bu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t cons_cx_iov_packer_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_iov_packer_reset(cons_cx_iov_packer_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x49B8DE47u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_0[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_iov_packer_step(cons_cx_iov_packer_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_0[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_3[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x1975159Bu;
      acc = cons_cx_iov_packer_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_iov_packer_rotl(acc ^ 0x49B8DE47u, 11u);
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

static int cons_cx_iov_packer_rebalance(cons_cx_iov_packer_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_3[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_iov_packer_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_iov_packer_fold_window(const cons_cx_iov_packer_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_0[idx_b];
    h = cons_cx_iov_packer_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x49B8DE47u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t cons_cx_backpressure_ema_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_backpressure_ema_reset(cons_cx_backpressure_ema_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x718DC975u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_1[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_backpressure_ema_step(cons_cx_backpressure_ema_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_1[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_4[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x030E8C55u;
      acc = cons_cx_backpressure_ema_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_backpressure_ema_rotl(acc ^ 0x718DC975u, 11u);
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

static int cons_cx_backpressure_ema_rebalance(cons_cx_backpressure_ema_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_4[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_backpressure_ema_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_backpressure_ema_fold_window(const cons_cx_backpressure_ema_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_1[idx_b];
    h = cons_cx_backpressure_ema_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x718DC975u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t cons_cx_splice_window_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_splice_window_reset(cons_cx_splice_window_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xB03522DDu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_9[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_splice_window_step(cons_cx_splice_window_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_9[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_2[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xD07BCEDDu;
      acc = cons_cx_splice_window_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_splice_window_rotl(acc ^ 0xB03522DDu, 11u);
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

static int cons_cx_splice_window_rebalance(cons_cx_splice_window_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_2[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_splice_window_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_splice_window_fold_window(const cons_cx_splice_window_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_9[idx_b];
    h = cons_cx_splice_window_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xB03522DDu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}


int cons_journal_admit_contract(const ipc_wire_config_t *cfg, uint32_t deploy_tier) {
  uint32_t stage_depth = (deploy_tier == CONS_IO_TIER_UNIT) ? 1u : 3u;
  uint64_t frame_bytes;
  uint64_t total_mem;
  if (!cfg || !ipc_wire_config_basic_valid(cfg)) {
    return -1;
  }
  if (cfg->enable_credit_ack != 1u || (cfg->ack_frame_mode != 1u && cfg->ack_frame_mode != 2u)) {
    return -1;
  }
  if (cfg->ack_step_frames < 1u || cfg->ack_step_frames > (cfg->credit_window / 2u)) {
    return -1;
  }
  if (cfg->lwm_frames < (stage_depth * cfg->ack_step_frames)) {
    return -1;
  }
  if (cfg->hwm_frames < (cfg->lwm_frames + cfg->ack_step_frames)) {
    return -1;
  }
  if ((cfg->hwm_frames + 4u) > cfg->credit_window) {
    return -1;
  }
  frame_bytes = (uint64_t)IPC_WIRE_HDR_BYTES + (uint64_t)cfg->max_frame_payload;
  if ((uint64_t)cfg->reasm_buf_bytes < (3ULL * frame_bytes + 1024ULL)) {
    return -1;
  }
  total_mem = (uint64_t)cfg->credit_window * frame_bytes + (uint64_t)cfg->reasm_buf_bytes;
  return (total_mem <= 212000ULL) ? 0 : -1;
}

static uint32_t cons_cx_audit_mix_crc(uint32_t ctl_lane,
                                      uint32_t seq,
                                      uint32_t payload_crc32c) {
  uint32_t salt;
  if (ctl_lane == 0u) {
    return payload_crc32c;
  }
  salt = k_cons_ctl_salt[ctl_lane & 3u] ^ (((seq + 1u) & 0xFFFFu) * 0x85EBCA6Bu);
  return payload_crc32c ^ salt;
}

static inline uint32_t cons_cx_frame_pacing_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_frame_pacing_reset(cons_cx_frame_pacing_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x9962B4A1u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_2[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_frame_pacing_step(cons_cx_frame_pacing_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_2[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_5[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x75D82405u;
      acc = cons_cx_frame_pacing_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_frame_pacing_rotl(acc ^ 0x9962B4A1u, 11u);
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

static int cons_cx_frame_pacing_rebalance(cons_cx_frame_pacing_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_5[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_frame_pacing_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_frame_pacing_fold_window(const cons_cx_frame_pacing_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_2[idx_b];
    h = cons_cx_frame_pacing_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x9962B4A1u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t cons_cx_epoch_window_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_epoch_window_reset(cons_cx_epoch_window_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xC1379FCFu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_3[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_epoch_window_step(cons_cx_epoch_window_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_3[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_6[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x5E725CB7u;
      acc = cons_cx_epoch_window_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_epoch_window_rotl(acc ^ 0xC1379FCFu, 11u);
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

static int cons_cx_epoch_window_rebalance(cons_cx_epoch_window_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_6[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_epoch_window_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_epoch_window_fold_window(const cons_cx_epoch_window_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_3[idx_b];
    h = cons_cx_epoch_window_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xC1379FCFu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t cons_cx_audit_ledger_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_audit_ledger_reset(cons_cx_audit_ledger_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xE90C8AFBu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_4[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_audit_ledger_step(cons_cx_audit_ledger_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_4[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_7[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x400BF767u;
      acc = cons_cx_audit_ledger_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_audit_ledger_rotl(acc ^ 0xE90C8AFBu, 11u);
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

static int cons_cx_audit_ledger_rebalance(cons_cx_audit_ledger_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_7[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_audit_ledger_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_audit_ledger_fold_window(const cons_cx_audit_ledger_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_4[idx_b];
    h = cons_cx_audit_ledger_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xE90C8AFBu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t cons_cx_burst_shaper_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_burst_shaper_reset(cons_cx_burst_shaper_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x10E17629u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_5[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_burst_shaper_step(cons_cx_burst_shaper_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_5[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_8[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xAAA56F11u;
      acc = cons_cx_burst_shaper_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_burst_shaper_rotl(acc ^ 0x10E17629u, 11u);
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

static int cons_cx_burst_shaper_rebalance(cons_cx_burst_shaper_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_8[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_burst_shaper_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_burst_shaper_fold_window(const cons_cx_burst_shaper_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_5[idx_b];
    h = cons_cx_burst_shaper_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x10E17629u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t cons_cx_drain_tracker_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_drain_tracker_reset(cons_cx_drain_tracker_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x38B66155u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_6[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_drain_tracker_step(cons_cx_drain_tracker_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_6[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_9[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x937E87C1u;
      acc = cons_cx_drain_tracker_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_drain_tracker_rotl(acc ^ 0x38B66155u, 11u);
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

static int cons_cx_drain_tracker_rebalance(cons_cx_drain_tracker_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_9[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_drain_tracker_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_drain_tracker_fold_window(const cons_cx_drain_tracker_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_6[idx_b];
    h = cons_cx_drain_tracker_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x38B66155u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t cons_cx_lane_arbiter_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_lane_arbiter_reset(cons_cx_lane_arbiter_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x608B4C83u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_7[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_lane_arbiter_step(cons_cx_lane_arbiter_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_7[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_0[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x85083E73u;
      acc = cons_cx_lane_arbiter_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_lane_arbiter_rotl(acc ^ 0x608B4C83u, 11u);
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

static int cons_cx_lane_arbiter_rebalance(cons_cx_lane_arbiter_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_0[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_lane_arbiter_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_lane_arbiter_fold_window(const cons_cx_lane_arbiter_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_7[idx_b];
    h = cons_cx_lane_arbiter_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x608B4C83u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t cons_cx_quorum_gate_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void cons_cx_quorum_gate_reset(cons_cx_quorum_gate_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xD80A0E09u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_cons_cx_mix_tbl_0[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t cons_cx_quorum_gate_step(cons_cx_quorum_gate_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_cons_cx_mix_tbl_0[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_cons_cx_mix_tbl_3[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x3A15668Du;
      acc = cons_cx_quorum_gate_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = cons_cx_quorum_gate_rotl(acc ^ 0xD80A0E09u, 11u);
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

static int cons_cx_quorum_gate_rebalance(cons_cx_quorum_gate_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_cons_cx_mix_tbl_3[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= cons_cx_quorum_gate_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t cons_cx_quorum_gate_fold_window(const cons_cx_quorum_gate_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_cons_cx_mix_tbl_0[idx_b];
    h = cons_cx_quorum_gate_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xD80A0E09u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

uint32_t cons_cx_runtime_selftest_digest(uint32_t seed_in) {
  uint8_t sample[8];
  uint32_t acc = seed_in ^ 0x5A5AA5A5u;
  uint32_t cred = 0u;
  size_t k;
  for (k = 0u; k < sizeof(sample); ++k) {
    sample[k] = (uint8_t)((seed_in >> ((k & 3u) * 8u)) ^ (uint32_t)(k * 19u));
  }
  {
    cons_cx_slab_arena_ctx_t st;
    cons_cx_slab_arena_reset(&st, 16u + (uint32_t)0u, 64u + (uint32_t)(0u * 8u));
    acc ^= cons_cx_slab_arena_step(&st, sample, sizeof(sample), (uint32_t)0u);
    if (cons_cx_slab_arena_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_slab_arena_fold_window(&st, 0u, 7u);
  }
  {
    cons_cx_wfq_sched_ctx_t st;
    cons_cx_wfq_sched_reset(&st, 16u + (uint32_t)1u, 64u + (uint32_t)(1u * 8u));
    acc ^= cons_cx_wfq_sched_step(&st, sample, sizeof(sample), (uint32_t)1u);
    if (cons_cx_wfq_sched_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_wfq_sched_fold_window(&st, 0u, 7u);
  }
  {
    cons_cx_rtt_ewma_ctx_t st;
    cons_cx_rtt_ewma_reset(&st, 16u + (uint32_t)2u, 64u + (uint32_t)(2u * 8u));
    acc ^= cons_cx_rtt_ewma_step(&st, sample, sizeof(sample), (uint32_t)2u);
    if (cons_cx_rtt_ewma_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_rtt_ewma_fold_window(&st, 0u, 7u);
  }
  {
    cons_cx_checksum_fold_ctx_t st;
    cons_cx_checksum_fold_reset(&st, 16u + (uint32_t)3u, 64u + (uint32_t)(3u * 8u));
    acc ^= cons_cx_checksum_fold_step(&st, sample, sizeof(sample), (uint32_t)3u);
    if (cons_cx_checksum_fold_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_checksum_fold_fold_window(&st, 0u, 7u);
  }
  {
    cons_cx_hdr_cursor_ctx_t st;
    cons_cx_hdr_cursor_reset(&st, 16u + (uint32_t)4u, 64u + (uint32_t)(4u * 8u));
    acc ^= cons_cx_hdr_cursor_step(&st, sample, sizeof(sample), (uint32_t)4u);
    if (cons_cx_hdr_cursor_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_hdr_cursor_fold_window(&st, 0u, 7u);
  }
  {
    cons_cx_stream_quota_ctx_t st;
    cons_cx_stream_quota_reset(&st, 16u + (uint32_t)5u, 64u + (uint32_t)(5u * 8u));
    acc ^= cons_cx_stream_quota_step(&st, sample, sizeof(sample), (uint32_t)5u);
    if (cons_cx_stream_quota_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_stream_quota_fold_window(&st, 0u, 7u);
  }
  {
    cons_cx_token_fsm_ctx_t st;
    cons_cx_token_fsm_reset(&st, 16u + (uint32_t)6u, 64u + (uint32_t)(6u * 8u));
    acc ^= cons_cx_token_fsm_step(&st, sample, sizeof(sample), (uint32_t)6u);
    if (cons_cx_token_fsm_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_token_fsm_fold_window(&st, 0u, 7u);
  }
  {
    cons_cx_credit_win_ctx_t st;
    cons_cx_credit_win_reset(&st, 16u + (uint32_t)7u, 64u + (uint32_t)(7u * 8u));
    acc ^= cons_cx_credit_win_step(&st, sample, sizeof(sample), (uint32_t)7u);
    if (cons_cx_credit_win_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_credit_win_fold_window(&st, 0u, 7u);
  }
  {
    cons_cx_hist_ring_ctx_t st;
    cons_cx_hist_ring_reset(&st, 16u + (uint32_t)8u, 64u + (uint32_t)(8u * 8u));
    acc ^= cons_cx_hist_ring_step(&st, sample, sizeof(sample), (uint32_t)8u);
    if (cons_cx_hist_ring_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_hist_ring_fold_window(&st, 0u, 7u);
  }
  {
    cons_cx_lease_map_ctx_t st;
    cons_cx_lease_map_reset(&st, 16u + (uint32_t)9u, 64u + (uint32_t)(9u * 8u));
    acc ^= cons_cx_lease_map_step(&st, sample, sizeof(sample), (uint32_t)9u);
    if (cons_cx_lease_map_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_lease_map_fold_window(&st, 0u, 7u);
  }
  {
    cons_cx_iov_packer_ctx_t st;
    cons_cx_iov_packer_reset(&st, 16u + (uint32_t)10u, 64u + (uint32_t)(10u * 8u));
    acc ^= cons_cx_iov_packer_step(&st, sample, sizeof(sample), (uint32_t)10u);
    if (cons_cx_iov_packer_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_iov_packer_fold_window(&st, 0u, 7u);
  }
  {
    cons_cx_backpressure_ema_ctx_t st;
    cons_cx_backpressure_ema_reset(&st, 16u + (uint32_t)11u, 64u + (uint32_t)(11u * 8u));
    acc ^= cons_cx_backpressure_ema_step(&st, sample, sizeof(sample), (uint32_t)11u);
    if (cons_cx_backpressure_ema_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_backpressure_ema_fold_window(&st, 0u, 7u);
  }
  {
    cons_cx_frame_pacing_ctx_t st;
    cons_cx_frame_pacing_reset(&st, 16u + (uint32_t)12u, 64u + (uint32_t)(12u * 8u));
    acc ^= cons_cx_frame_pacing_step(&st, sample, sizeof(sample), (uint32_t)12u);
    if (cons_cx_frame_pacing_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_frame_pacing_fold_window(&st, 0u, 7u);
  }
  {
    cons_cx_epoch_window_ctx_t st;
    cons_cx_epoch_window_reset(&st, 16u + (uint32_t)13u, 64u + (uint32_t)(13u * 8u));
    acc ^= cons_cx_epoch_window_step(&st, sample, sizeof(sample), (uint32_t)13u);
    if (cons_cx_epoch_window_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_epoch_window_fold_window(&st, 0u, 7u);
  }
  {
    cons_cx_audit_ledger_ctx_t st;
    cons_cx_audit_ledger_reset(&st, 16u + (uint32_t)14u, 64u + (uint32_t)(14u * 8u));
    acc ^= cons_cx_audit_ledger_step(&st, sample, sizeof(sample), (uint32_t)14u);
    if (cons_cx_audit_ledger_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_audit_ledger_fold_window(&st, 0u, 7u);
  }
  {
    cons_cx_burst_shaper_ctx_t st;
    cons_cx_burst_shaper_reset(&st, 16u + (uint32_t)15u, 64u + (uint32_t)(15u * 8u));
    acc ^= cons_cx_burst_shaper_step(&st, sample, sizeof(sample), (uint32_t)15u);
    if (cons_cx_burst_shaper_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_burst_shaper_fold_window(&st, 0u, 7u);
  }
  {
    cons_cx_drain_tracker_ctx_t st;
    cons_cx_drain_tracker_reset(&st, 16u + (uint32_t)16u, 64u + (uint32_t)(16u * 8u));
    acc ^= cons_cx_drain_tracker_step(&st, sample, sizeof(sample), (uint32_t)16u);
    if (cons_cx_drain_tracker_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_drain_tracker_fold_window(&st, 0u, 7u);
  }
  {
    cons_cx_lane_arbiter_ctx_t st;
    cons_cx_lane_arbiter_reset(&st, 16u + (uint32_t)17u, 64u + (uint32_t)(17u * 8u));
    acc ^= cons_cx_lane_arbiter_step(&st, sample, sizeof(sample), (uint32_t)17u);
    if (cons_cx_lane_arbiter_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_lane_arbiter_fold_window(&st, 0u, 7u);
  }
  {
    cons_cx_congestion_pid_ctx_t st;
    cons_cx_congestion_pid_reset(&st, 16u + (uint32_t)18u, 64u + (uint32_t)(18u * 8u));
    acc ^= cons_cx_congestion_pid_step(&st, sample, sizeof(sample), (uint32_t)18u);
    if (cons_cx_congestion_pid_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_congestion_pid_fold_window(&st, 0u, 7u);
  }
  {
    cons_cx_splice_window_ctx_t st;
    cons_cx_splice_window_reset(&st, 16u + (uint32_t)19u, 64u + (uint32_t)(19u * 8u));
    acc ^= cons_cx_splice_window_step(&st, sample, sizeof(sample), (uint32_t)19u);
    if (cons_cx_splice_window_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_splice_window_fold_window(&st, 0u, 7u);
  }
  {
    cons_cx_quorum_gate_ctx_t st;
    cons_cx_quorum_gate_reset(&st, 16u + (uint32_t)20u, 64u + (uint32_t)(20u * 8u));
    acc ^= cons_cx_quorum_gate_step(&st, sample, sizeof(sample), (uint32_t)20u);
    if (cons_cx_quorum_gate_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= cons_cx_quorum_gate_fold_window(&st, 0u, 7u);
  }
  return acc;
}


uint32_t cons_journal_step_auth(uint32_t prev_auth,
                                uint32_t seq,
                                uint32_t payload_len,
                                uint32_t flags,
                                uint32_t payload_crc32c) {
  uint32_t ctl = cons_cx_classify_ctl_lane(flags);
  uint32_t carry = cons_cx_epoch_carry_hb(prev_auth, ctl, payload_len);
  uint32_t mix = cons_cx_audit_mix_crc(ctl, seq, payload_crc32c);
  return carry ^ mix;
}

uint32_t cons_journal_seal_ack_tag(const ipc_wire_config_t *cfg,
                                   uint32_t acked_frames,
                                   uint32_t rolling_auth32) {
  if (!cfg || cfg->ack_frame_mode != 2u) {
    return cfg ? cfg->credit_window : 0u;
  }
  return (((cfg->credit_window << 16) ^ (acked_frames & 0xFFFFu)) ^ rolling_auth32);
}
