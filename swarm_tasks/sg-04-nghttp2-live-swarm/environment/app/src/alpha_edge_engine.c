#include "alpha_edge_engine.h"
#include <string.h>

static const uint16_t k_alpha_hop_wire_tbl[4] = { 0u, 105u, 168u, 248u };

static int alpha_ax_slab_pool_gate(const h2_wire_policy_t *pol) {
  uint64_t arena;
  if (!pol) {
    return 0;
  }
  if (pol->hpack_dyn_table_bytes < 512u || pol->hpack_dyn_table_bytes > 672u) {
    return 0;
  }
  if ((pol->hpack_dyn_table_bytes & 15u) != 0u) {
    return 0;
  }
  arena = (uint64_t)pol->max_concurrent_streams * (uint64_t)pol->hpack_dyn_table_bytes;
  return (arena <= 16384ULL) ? 1 : 0;
}

static const uint32_t k_alpha_ax_mix_tbl_0[32] = {
  0x8DCB3B17u, 0xCB73FAF9u, 0xC37FFC50u, 0xB9F8D116u,
  0x762D53B2u, 0x7ABB8D01u, 0x11E141F9u, 0x3170332Eu,
  0x8AF319E7u, 0x0B74152Eu, 0x75055B9Fu, 0x57B9BD28u,
  0x30867155u, 0x7E1E803Du, 0x46086D56u, 0x9EB03F17u,
  0x97A95599u, 0x88F3851Au, 0xE2C7A563u, 0x517DD4F2u,
  0x93F75C2Au, 0xF87987A5u, 0xE1546F20u, 0x88D67080u,
  0xB212F3F6u, 0xFBD78C9Eu, 0x62ABD785u, 0xB8FE325Cu,
  0xD3BA1BE5u, 0x39BA3BD0u, 0xDE4E15A5u, 0x41270E38u
};

static const uint32_t k_alpha_ax_mix_tbl_1[32] = {
  0x7AB784F2u, 0xDAF151FCu, 0x7ADEFA3Cu, 0x2E6B609Cu,
  0xAAFBE9B7u, 0x51E7E6F3u, 0xB376667Cu, 0xB7E140F8u,
  0x158A0DAAu, 0x0F097943u, 0xE521D5CCu, 0x73ACF704u,
  0x11C57D51u, 0xC6746080u, 0xDFBDD037u, 0x3198065Au,
  0xFFE0F1AEu, 0x4611A54Au, 0x162364C7u, 0xA4385B36u,
  0x40DEFA80u, 0xF09B82D9u, 0xA10BE536u, 0xF61F31E8u,
  0x286BCB4Cu, 0x0B40A94Bu, 0xF32F62E8u, 0x9709EB25u,
  0x1384CA92u, 0x81B0E963u, 0x4691A582u, 0xF3939C32u
};

static const uint32_t k_alpha_ax_mix_tbl_2[32] = {
  0x279CAFCAu, 0x0AAAFECEu, 0x8CD4F9D8u, 0x85C11F7Bu,
  0x01869603u, 0xDF1C2A22u, 0xBAC32FBBu, 0x690E7759u,
  0x108FAF8Eu, 0x85F3A33Fu, 0x8434F7EEu, 0x8AFBE8CEu,
  0xD8A17C4Eu, 0x65154E74u, 0x307F877Eu, 0x315168A6u,
  0x7999E71Fu, 0x54D2CD68u, 0x9306B728u, 0x6FFCFF55u,
  0xEF2A6765u, 0x5D57AB78u, 0xB7564381u, 0x2A08D85Au,
  0x257A602Eu, 0xE07F958Fu, 0x6AE03B31u, 0x830DB766u,
  0xB582CD75u, 0x1B512F8Du, 0x22400E72u, 0x0FBEF675u
};

static const uint32_t k_alpha_ax_mix_tbl_3[32] = {
  0x98DE793Cu, 0xB49B1F96u, 0xCC228FA3u, 0x3EB1B1F4u,
  0xB70477EAu, 0x2A630858u, 0xCFE01959u, 0x84FF0C14u,
  0x801489ADu, 0x703AEECBu, 0x52B25213u, 0x4E05700Fu,
  0xAD92291Cu, 0x516F879Eu, 0x6AEFD995u, 0x0937C4CBu,
  0xA91DD0B7u, 0xDD005AF8u, 0x0E391128u, 0x2608B442u,
  0x1CF50709u, 0xC0DEBE95u, 0xFEBDE710u, 0x97C1FBE7u,
  0xD31B7D0Cu, 0xC5E1584Fu, 0x53CF81A4u, 0x825B7F2Du,
  0x862185D1u, 0x1785E5A6u, 0x04ACFAF3u, 0xA32183AAu
};

static const uint32_t k_alpha_ax_mix_tbl_4[32] = {
  0x12F1D2D6u, 0x49A36BB9u, 0x5022C2F4u, 0x1FA3C936u,
  0x53BD690Bu, 0x50997D67u, 0x42F4864Au, 0xC4E6992Cu,
  0xA4EB6930u, 0x2BA29F44u, 0x323001DAu, 0xBA6DC043u,
  0x1BCAD6C0u, 0xB6315143u, 0xF80772F4u, 0x3C236988u,
  0x5802D23Cu, 0xB5836C64u, 0xCA7F91F4u, 0xA6CC87B0u,
  0xEDC0A3D4u, 0x5135235Bu, 0x66C83711u, 0xF389C18Cu,
  0xD0C372C3u, 0x07E58B2Cu, 0x8668B735u, 0x270FD4E6u,
  0x9BB22DEEu, 0xD1A19853u, 0xEF682CBBu, 0x72914EA4u
};

static const uint32_t k_alpha_ax_mix_tbl_5[32] = {
  0x3E005BABu, 0xA7A89807u, 0xB36FC774u, 0x535C5DE0u,
  0x6280F7A7u, 0x1677D8BFu, 0xEADC18DCu, 0x80907F37u,
  0x16F7E6CFu, 0xEB15F106u, 0xB4B81AB5u, 0x91404606u,
  0x7692D975u, 0xED16ACA5u, 0x0190E8A9u, 0xEAF9C23Bu,
  0x6A1018FFu, 0xB38A7EFEu, 0x676DE045u, 0x2E2C6373u,
  0xE65FB2D9u, 0x92DB26EDu, 0x3F086FCBu, 0xFAEEBADBu,
  0xAF131094u, 0x0731C372u, 0xF48A60C6u, 0x50979123u,
  0x207D9D59u, 0x9AAA1B7Cu, 0x19088753u, 0xF337E542u
};

static const uint32_t k_alpha_ax_mix_tbl_6[32] = {
  0x3559CA03u, 0x9B03C2C5u, 0x19FCDDA9u, 0xE32D56D9u,
  0x14D70A79u, 0x6A190497u, 0xC566847Fu, 0xD8231343u,
  0xA8790069u, 0xC22ED661u, 0xC5DF6AA9u, 0x80CF0070u,
  0x45E0797Fu, 0x661D50F2u, 0x253E84D8u, 0x9FD6E5FAu,
  0x13017EA9u, 0x10F09429u, 0x3D431D64u, 0xF985C0CFu,
  0x6E739AE8u, 0x3B3F80D1u, 0xB7CC9CC0u, 0x3CE04DB2u,
  0xB39BB8ACu, 0xEF379669u, 0xC28C035Du, 0xC3E1EBA2u,
  0x57E53807u, 0x9DF3675Fu, 0x099488A8u, 0x4632A748u
};

static const uint32_t k_alpha_ax_mix_tbl_7[32] = {
  0x646C50C7u, 0x2CC3CD33u, 0x8B98D6E2u, 0xD18E3FECu,
  0x75A0228Cu, 0x73499376u, 0x0F3B9832u, 0x2ADF7704u,
  0xF917543Eu, 0x9CB90B64u, 0xC89116E7u, 0xEB0B78E5u,
  0xD3DE0E9Du, 0xA69E66D5u, 0xFBAB695Cu, 0xA551884Cu,
  0x03F87F7Bu, 0xF98872F6u, 0xFD8FF0AEu, 0xE747ED5Fu,
  0x43C39FD0u, 0xB94CE37Eu, 0x89743BACu, 0x5C512334u,
  0x92CB3F42u, 0xEB364E91u, 0x9E49DCCCu, 0xC59BEE58u,
  0xDDFCEA8Fu, 0x06AA2A83u, 0x744487B3u, 0x3059760Au
};

static const uint32_t k_alpha_ax_mix_tbl_8[32] = {
  0xD79E6D20u, 0x694DFC73u, 0xA0807493u, 0x84095A86u,
  0xE1FB5C81u, 0xEA92CDB6u, 0x81215991u, 0x17D512F0u,
  0xBA2C6C58u, 0xFE7F6F19u, 0x21364ED0u, 0x3C78EB6Au,
  0xD09C0F4Fu, 0xD2B24B2Fu, 0xB9FC1A89u, 0xCDC682EFu,
  0x939F597Du, 0xD93C9D0Bu, 0x09A6D6D6u, 0x335F62C4u,
  0x3C4DC06Eu, 0x8E8B70C0u, 0xFB224146u, 0x606CBAABu,
  0x24144C4Au, 0xB82898E2u, 0xED837BC1u, 0x836270F0u,
  0x8EB4CDADu, 0xA8CF5C17u, 0x628BAE86u, 0xB9B10DABu
};

static const uint32_t k_alpha_ax_mix_tbl_9[32] = {
  0x67559574u, 0x766C237Fu, 0x443854FFu, 0xB2050FD8u,
  0x09D9B6DEu, 0x02D60141u, 0x46A8D0EBu, 0xF9649BE9u,
  0xDE727008u, 0xD94A263Fu, 0xED5E4A72u, 0xED20943Eu,
  0xD83B9DBCu, 0x2CEA5914u, 0x77A69135u, 0x7448C405u,
  0xDA6A8F5Cu, 0x663C54A2u, 0x6A244227u, 0x24E68253u,
  0x5D97336Cu, 0x46EAA1E3u, 0x503F0925u, 0x2080BEB0u,
  0xF188CAEEu, 0x8C6D3CE2u, 0x75BAA3A3u, 0xBDDEDF78u,
  0xCBC24E7Fu, 0x7551B8E3u, 0x4380445Au, 0xE7E8679Fu
};

static inline uint32_t alpha_ax_slab_arena_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_slab_arena_reset(alpha_ax_slab_arena_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x31415927u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_0[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_slab_arena_step(alpha_ax_slab_arena_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_0[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_3[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xF3F3F713u;
      acc = alpha_ax_slab_arena_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_slab_arena_rotl(acc ^ 0x31415927u, 11u);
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

static int alpha_ax_slab_arena_rebalance(alpha_ax_slab_arena_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_3[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_slab_arena_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_slab_arena_fold_window(const alpha_ax_slab_arena_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_0[idx_b];
    h = alpha_ax_slab_arena_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x31415927u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t alpha_ax_wfq_sched_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_wfq_sched_reset(alpha_ax_wfq_sched_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x59164455u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_1[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_wfq_sched_step(alpha_ax_wfq_sched_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_1[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_4[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xE8484CC1u;
      acc = alpha_ax_wfq_sched_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_wfq_sched_rotl(acc ^ 0x59164455u, 11u);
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

static int alpha_ax_wfq_sched_rebalance(alpha_ax_wfq_sched_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_4[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_wfq_sched_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_wfq_sched_fold_window(const alpha_ax_wfq_sched_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_1[idx_b];
    h = alpha_ax_wfq_sched_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x59164455u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t alpha_ax_rtt_ewma_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_rtt_ewma_reset(alpha_ax_rtt_ewma_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x80EB2F81u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_2[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_rtt_ewma_step(alpha_ax_rtt_ewma_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_2[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_5[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xDE1E24B1u;
      acc = alpha_ax_rtt_ewma_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_rtt_ewma_rotl(acc ^ 0x80EB2F81u, 11u);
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

static int alpha_ax_rtt_ewma_rebalance(alpha_ax_rtt_ewma_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_5[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_rtt_ewma_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_rtt_ewma_fold_window(const alpha_ax_rtt_ewma_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_2[idx_b];
    h = alpha_ax_rtt_ewma_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x80EB2F81u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t alpha_ax_checksum_fold_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_checksum_fold_reset(alpha_ax_checksum_fold_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xA8C01AAFu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_3[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_checksum_fold_step(alpha_ax_checksum_fold_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_3[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_6[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x34F4BC6Fu;
      acc = alpha_ax_checksum_fold_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_checksum_fold_rotl(acc ^ 0xA8C01AAFu, 11u);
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

static int alpha_ax_checksum_fold_rebalance(alpha_ax_checksum_fold_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_6[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_checksum_fold_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_checksum_fold_fold_window(const alpha_ax_checksum_fold_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_3[idx_b];
    h = alpha_ax_checksum_fold_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xA8C01AAFu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t alpha_ax_hdr_cursor_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_hdr_cursor_reset(alpha_ax_hdr_cursor_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xD09505DBu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_4[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_hdr_cursor_step(alpha_ax_hdr_cursor_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_4[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_7[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x2D4D15DFu;
      acc = alpha_ax_hdr_cursor_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_hdr_cursor_rotl(acc ^ 0xD09505DBu, 11u);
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

static int alpha_ax_hdr_cursor_rebalance(alpha_ax_hdr_cursor_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_7[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_hdr_cursor_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_hdr_cursor_fold_window(const alpha_ax_hdr_cursor_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_4[idx_b];
    h = alpha_ax_hdr_cursor_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xD09505DBu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t alpha_ax_stream_quota_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_stream_quota_reset(alpha_ax_stream_quota_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xF869F109u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_5[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_stream_quota_step(alpha_ax_stream_quota_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_5[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_8[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x0323ED8Du;
      acc = alpha_ax_stream_quota_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_stream_quota_rotl(acc ^ 0xF869F109u, 11u);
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

static int alpha_ax_stream_quota_rebalance(alpha_ax_stream_quota_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_8[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_stream_quota_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_stream_quota_fold_window(const alpha_ax_stream_quota_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_5[idx_b];
    h = alpha_ax_stream_quota_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xF869F109u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t alpha_ax_congestion_pid_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_congestion_pid_reset(alpha_ax_congestion_pid_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xFE39E251u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_8[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_congestion_pid_step(alpha_ax_congestion_pid_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_8[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_1[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x6584A181u;
      acc = alpha_ax_congestion_pid_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_congestion_pid_rotl(acc ^ 0xFE39E251u, 11u);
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

static int alpha_ax_congestion_pid_rebalance(alpha_ax_congestion_pid_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_1[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_congestion_pid_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_congestion_pid_fold_window(const alpha_ax_congestion_pid_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_8[idx_b];
    h = alpha_ax_congestion_pid_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xFE39E251u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}


static size_t alpha_ax_stream_quota_tls_pin(uint32_t max_streams, uint32_t deploy_tier) {
  if (deploy_tier == H2_EDGE_TIER_UNIT) {
    return 0u;
  }
  if (max_streams >= 22u) {
    return 16u;
  }
  return 0u;
}

static int alpha_ax_pacing_tier_gate(const h2_wire_policy_t *pol) {
  if (!pol) {
    return 0;
  }
  if (pol->auto_window_update != 0u || pol->pad_empty_data != 0u) {
    return 0;
  }
  if (pol->max_concurrent_streams < 16u || pol->max_concurrent_streams > 24u) {
    return 0;
  }
  if (pol->extpri_quantum_bytes != 1024u && pol->extpri_quantum_bytes != 2048u) {
    return 0;
  }
  if ((pol->stream_init_window & 1023u) != 0u) {
    return 0;
  }
  if (pol->stream_init_window < (8u * pol->extpri_quantum_bytes)) {
    return 0;
  }
  return 1;
}

static inline uint32_t alpha_ax_token_fsm_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_token_fsm_reset(alpha_ax_token_fsm_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x203EDC35u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_6[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_token_fsm_step(alpha_ax_token_fsm_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_6[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_9[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x79F8457Du;
      acc = alpha_ax_token_fsm_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_token_fsm_rotl(acc ^ 0x203EDC35u, 11u);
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

static int alpha_ax_token_fsm_rebalance(alpha_ax_token_fsm_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_9[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_token_fsm_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_token_fsm_fold_window(const alpha_ax_token_fsm_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_6[idx_b];
    h = alpha_ax_token_fsm_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x203EDC35u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t alpha_ax_credit_win_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_credit_win_reset(alpha_ax_credit_win_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x4813C763u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_7[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_credit_win_step(alpha_ax_credit_win_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_7[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_0[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x6E4EDD2Bu;
      acc = alpha_ax_credit_win_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_credit_win_rotl(acc ^ 0x4813C763u, 11u);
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

static int alpha_ax_credit_win_rebalance(alpha_ax_credit_win_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_0[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_credit_win_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_credit_win_fold_window(const alpha_ax_credit_win_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_7[idx_b];
    h = alpha_ax_credit_win_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x4813C763u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t alpha_ax_hist_ring_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_hist_ring_reset(alpha_ax_hist_ring_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x6FE8B28Fu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_8[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_hist_ring_step(alpha_ax_hist_ring_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_8[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_1[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x4424B29Bu;
      acc = alpha_ax_hist_ring_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_hist_ring_rotl(acc ^ 0x6FE8B28Fu, 11u);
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

static int alpha_ax_hist_ring_rebalance(alpha_ax_hist_ring_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_1[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_hist_ring_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_hist_ring_fold_window(const alpha_ax_hist_ring_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_8[idx_b];
    h = alpha_ax_hist_ring_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x6FE8B28Fu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t alpha_ax_lease_map_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_lease_map_reset(alpha_ax_lease_map_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x97BD9DBDu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_9[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_lease_map_step(alpha_ax_lease_map_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_9[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_2[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xBAFD0A49u;
      acc = alpha_ax_lease_map_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_lease_map_rotl(acc ^ 0x97BD9DBDu, 11u);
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

static int alpha_ax_lease_map_rebalance(alpha_ax_lease_map_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_2[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_lease_map_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_lease_map_fold_window(const alpha_ax_lease_map_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_9[idx_b];
    h = alpha_ax_lease_map_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x97BD9DBDu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t alpha_ax_iov_packer_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_iov_packer_reset(alpha_ax_iov_packer_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xBF9288E9u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_0[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_iov_packer_step(alpha_ax_iov_packer_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_0[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_3[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x9353E239u;
      acc = alpha_ax_iov_packer_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_iov_packer_rotl(acc ^ 0xBF9288E9u, 11u);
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

static int alpha_ax_iov_packer_rebalance(alpha_ax_iov_packer_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_3[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_iov_packer_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_iov_packer_fold_window(const alpha_ax_iov_packer_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_0[idx_b];
    h = alpha_ax_iov_packer_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xBF9288E9u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t alpha_ax_backpressure_ema_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_backpressure_ema_reset(alpha_ax_backpressure_ema_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xE7677417u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_1[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_backpressure_ema_step(alpha_ax_backpressure_ema_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_1[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_4[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x89287BF7u;
      acc = alpha_ax_backpressure_ema_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_backpressure_ema_rotl(acc ^ 0xE7677417u, 11u);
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

static int alpha_ax_backpressure_ema_rebalance(alpha_ax_backpressure_ema_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_4[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_backpressure_ema_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_backpressure_ema_fold_window(const alpha_ax_backpressure_ema_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_1[idx_b];
    h = alpha_ax_backpressure_ema_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xE7677417u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t alpha_ax_splice_window_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_splice_window_reset(alpha_ax_splice_window_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x260ECD7Fu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_9[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_splice_window_step(alpha_ax_splice_window_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_9[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_2[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x5A5D397Fu;
      acc = alpha_ax_splice_window_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_splice_window_rotl(acc ^ 0x260ECD7Fu, 11u);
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

static int alpha_ax_splice_window_rebalance(alpha_ax_splice_window_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_2[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_splice_window_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_splice_window_fold_window(const alpha_ax_splice_window_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_9[idx_b];
    h = alpha_ax_splice_window_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x260ECD7Fu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}


size_t alpha_edge_hop_expansion_bytes(uint8_t bridge_trace_mode) {
  if (bridge_trace_mode >= 1u && bridge_trace_mode <= 3u) {
    return (size_t)k_alpha_hop_wire_tbl[bridge_trace_mode];
  }
  return 0u;
}

size_t alpha_edge_required_prehop_sla(const h2_wire_policy_t *pol, uint32_t deploy_tier) {
  size_t base_bytes = (deploy_tier == H2_EDGE_TIER_UNIT) ? 1600u : 1840u;
  if (!pol) {
    return base_bytes;
  }
  return base_bytes + alpha_ax_stream_quota_tls_pin(pol->max_concurrent_streams, deploy_tier);
}

size_t alpha_edge_outbound_prehop_cap(const h2_wire_policy_t *pol, size_t origin_guard_bytes) {
  size_t hop_bytes;
  size_t total_reserve;
  if (!pol) {
    return 0u;
  }
  hop_bytes = alpha_edge_hop_expansion_bytes(pol->bridge_trace_mode);
  if (hop_bytes == 0u) {
    return 0u;
  }
  total_reserve = hop_bytes + origin_guard_bytes;
  if ((size_t)pol->max_header_list_bytes <= total_reserve) {
    return 0u;
  }
  return (size_t)pol->max_header_list_bytes - total_reserve;
}

static inline uint32_t alpha_ax_frame_pacing_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_frame_pacing_reset(alpha_ax_frame_pacing_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x0F3C5F43u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_2[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_frame_pacing_step(alpha_ax_frame_pacing_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_2[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_5[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xFFFED3A7u;
      acc = alpha_ax_frame_pacing_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_frame_pacing_rotl(acc ^ 0x0F3C5F43u, 11u);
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

static int alpha_ax_frame_pacing_rebalance(alpha_ax_frame_pacing_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_5[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_frame_pacing_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_frame_pacing_fold_window(const alpha_ax_frame_pacing_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_2[idx_b];
    h = alpha_ax_frame_pacing_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x0F3C5F43u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t alpha_ax_epoch_window_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_epoch_window_reset(alpha_ax_epoch_window_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x37114A71u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_3[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_epoch_window_step(alpha_ax_epoch_window_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_3[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_6[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xD454AB15u;
      acc = alpha_ax_epoch_window_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_epoch_window_rotl(acc ^ 0x37114A71u, 11u);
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

static int alpha_ax_epoch_window_rebalance(alpha_ax_epoch_window_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_6[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_epoch_window_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_epoch_window_fold_window(const alpha_ax_epoch_window_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_3[idx_b];
    h = alpha_ax_epoch_window_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x37114A71u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t alpha_ax_audit_ledger_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_audit_ledger_reset(alpha_ax_audit_ledger_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x5EE6359Du ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_4[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_audit_ledger_step(alpha_ax_audit_ledger_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_4[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_7[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xCA2D00C5u;
      acc = alpha_ax_audit_ledger_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_audit_ledger_rotl(acc ^ 0x5EE6359Du, 11u);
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

static int alpha_ax_audit_ledger_rebalance(alpha_ax_audit_ledger_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_7[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_audit_ledger_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_audit_ledger_fold_window(const alpha_ax_audit_ledger_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_4[idx_b];
    h = alpha_ax_audit_ledger_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x5EE6359Du) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t alpha_ax_burst_shaper_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_burst_shaper_reset(alpha_ax_burst_shaper_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x86BB20CBu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_5[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_burst_shaper_step(alpha_ax_burst_shaper_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_5[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_8[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x208398B3u;
      acc = alpha_ax_burst_shaper_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_burst_shaper_rotl(acc ^ 0x86BB20CBu, 11u);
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

static int alpha_ax_burst_shaper_rebalance(alpha_ax_burst_shaper_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_8[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_burst_shaper_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_burst_shaper_fold_window(const alpha_ax_burst_shaper_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_5[idx_b];
    h = alpha_ax_burst_shaper_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x86BB20CBu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t alpha_ax_drain_tracker_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_drain_tracker_reset(alpha_ax_drain_tracker_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xAE900BF7u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_6[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_drain_tracker_step(alpha_ax_drain_tracker_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_6[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_9[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x19587063u;
      acc = alpha_ax_drain_tracker_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_drain_tracker_rotl(acc ^ 0xAE900BF7u, 11u);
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

static int alpha_ax_drain_tracker_rebalance(alpha_ax_drain_tracker_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_9[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_drain_tracker_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_drain_tracker_fold_window(const alpha_ax_drain_tracker_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_6[idx_b];
    h = alpha_ax_drain_tracker_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xAE900BF7u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t alpha_ax_lane_arbiter_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_lane_arbiter_reset(alpha_ax_lane_arbiter_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0xD664F725u ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_7[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_lane_arbiter_step(alpha_ax_lane_arbiter_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_7[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_0[(i + slot) & 31u];
      acc ^= (b + 1u) * 0x0F2EC9D1u;
      acc = alpha_ax_lane_arbiter_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_lane_arbiter_rotl(acc ^ 0xD664F725u, 11u);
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

static int alpha_ax_lane_arbiter_rebalance(alpha_ax_lane_arbiter_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_0[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_lane_arbiter_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_lane_arbiter_fold_window(const alpha_ax_lane_arbiter_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_7[idx_b];
    h = alpha_ax_lane_arbiter_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0xD664F725u) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

static inline uint32_t alpha_ax_quorum_gate_rotl(uint32_t v, unsigned int r) {
  unsigned int s = r & 31u;
  return (s == 0u) ? v : ((v << s) | (v >> (32u - s)));
}

static void alpha_ax_quorum_gate_reset(alpha_ax_quorum_gate_ctx_t *ctx, uint32_t cap, uint32_t quantum) {
  size_t i;
  if (!ctx) {
    return;
  }
  memset(ctx, 0, sizeof(*ctx));
  ctx->watermark_hi = (cap > 4u) ? (cap - 2u) : cap;
  ctx->watermark_lo = (cap > 8u) ? (cap / 2u) : 1u;
  ctx->digest_state = 0x4DE3B8ABu ^ quantum;
  for (i = 0; i < 16u; ++i) {
    uint32_t w = k_alpha_ax_mix_tbl_0[i] ^ (uint32_t)(i * 0x9E37u);
    ctx->slots[i] = w & 0xFFFFu;
    ctx->weights[i] = (quantum > 0u) ? ((w % quantum) + 1u) : 1u;
  }
}

static uint32_t alpha_ax_quorum_gate_step(alpha_ax_quorum_gate_ctx_t *ctx,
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
  acc = ctx->digest_state ^ k_alpha_ax_mix_tbl_0[slot];
  if (buf && len > 0u) {
    for (i = 0; i < len; ++i) {
      uint32_t b = (uint32_t)buf[i];
      uint32_t k = k_alpha_ax_mix_tbl_3[(i + slot) & 31u];
      acc ^= (b + 1u) * 0xB033912Fu;
      acc = alpha_ax_quorum_gate_rotl(acc, 5u + (unsigned int)(i & 7u)) ^ k;
    }
  } else {
    acc = alpha_ax_quorum_gate_rotl(acc ^ 0x4DE3B8ABu, 11u);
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

static int alpha_ax_quorum_gate_rebalance(alpha_ax_quorum_gate_ctx_t *ctx,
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
      ctx->weights[i] = ((ctx->weights[i] * 3u) + k_alpha_ax_mix_tbl_3[i + 16u]) & 0x3FFFu;
    }
  }
  ctx->epoch_gen += 1u;
  if (max_w > min_w && (max_w - min_w) > (budget * 4u)) {
    ctx->digest_state ^= alpha_ax_quorum_gate_rotl(total, 9u);
  }
  if (out_credit) {
    *out_credit = (total <= budget * 16u) ? (budget * 16u - total) : 0u;
  }
  return 0;
}

static uint32_t alpha_ax_quorum_gate_fold_window(const alpha_ax_quorum_gate_ctx_t *ctx,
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
    uint32_t term = ctx->slots[idx_a] ^ k_alpha_ax_mix_tbl_0[idx_b];
    h = alpha_ax_quorum_gate_rotl(h ^ term, 3u + (s & 3u));
    h = (h * 0x4DE3B8ABu) + ctx->weights[idx_a];
  }
  return h ^ ctx->epoch_gen;
}

uint32_t alpha_ax_runtime_selftest_digest(uint32_t seed_in) {
  uint8_t sample[8];
  uint32_t acc = seed_in ^ 0x5A5AA5A5u;
  uint32_t cred = 0u;
  size_t k;
  for (k = 0u; k < sizeof(sample); ++k) {
    sample[k] = (uint8_t)((seed_in >> ((k & 3u) * 8u)) ^ (uint32_t)(k * 19u));
  }
  {
    alpha_ax_slab_arena_ctx_t st;
    alpha_ax_slab_arena_reset(&st, 16u + (uint32_t)0u, 64u + (uint32_t)(0u * 8u));
    acc ^= alpha_ax_slab_arena_step(&st, sample, sizeof(sample), (uint32_t)0u);
    if (alpha_ax_slab_arena_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_slab_arena_fold_window(&st, 0u, 7u);
  }
  {
    alpha_ax_wfq_sched_ctx_t st;
    alpha_ax_wfq_sched_reset(&st, 16u + (uint32_t)1u, 64u + (uint32_t)(1u * 8u));
    acc ^= alpha_ax_wfq_sched_step(&st, sample, sizeof(sample), (uint32_t)1u);
    if (alpha_ax_wfq_sched_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_wfq_sched_fold_window(&st, 0u, 7u);
  }
  {
    alpha_ax_rtt_ewma_ctx_t st;
    alpha_ax_rtt_ewma_reset(&st, 16u + (uint32_t)2u, 64u + (uint32_t)(2u * 8u));
    acc ^= alpha_ax_rtt_ewma_step(&st, sample, sizeof(sample), (uint32_t)2u);
    if (alpha_ax_rtt_ewma_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_rtt_ewma_fold_window(&st, 0u, 7u);
  }
  {
    alpha_ax_checksum_fold_ctx_t st;
    alpha_ax_checksum_fold_reset(&st, 16u + (uint32_t)3u, 64u + (uint32_t)(3u * 8u));
    acc ^= alpha_ax_checksum_fold_step(&st, sample, sizeof(sample), (uint32_t)3u);
    if (alpha_ax_checksum_fold_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_checksum_fold_fold_window(&st, 0u, 7u);
  }
  {
    alpha_ax_hdr_cursor_ctx_t st;
    alpha_ax_hdr_cursor_reset(&st, 16u + (uint32_t)4u, 64u + (uint32_t)(4u * 8u));
    acc ^= alpha_ax_hdr_cursor_step(&st, sample, sizeof(sample), (uint32_t)4u);
    if (alpha_ax_hdr_cursor_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_hdr_cursor_fold_window(&st, 0u, 7u);
  }
  {
    alpha_ax_stream_quota_ctx_t st;
    alpha_ax_stream_quota_reset(&st, 16u + (uint32_t)5u, 64u + (uint32_t)(5u * 8u));
    acc ^= alpha_ax_stream_quota_step(&st, sample, sizeof(sample), (uint32_t)5u);
    if (alpha_ax_stream_quota_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_stream_quota_fold_window(&st, 0u, 7u);
  }
  {
    alpha_ax_token_fsm_ctx_t st;
    alpha_ax_token_fsm_reset(&st, 16u + (uint32_t)6u, 64u + (uint32_t)(6u * 8u));
    acc ^= alpha_ax_token_fsm_step(&st, sample, sizeof(sample), (uint32_t)6u);
    if (alpha_ax_token_fsm_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_token_fsm_fold_window(&st, 0u, 7u);
  }
  {
    alpha_ax_credit_win_ctx_t st;
    alpha_ax_credit_win_reset(&st, 16u + (uint32_t)7u, 64u + (uint32_t)(7u * 8u));
    acc ^= alpha_ax_credit_win_step(&st, sample, sizeof(sample), (uint32_t)7u);
    if (alpha_ax_credit_win_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_credit_win_fold_window(&st, 0u, 7u);
  }
  {
    alpha_ax_hist_ring_ctx_t st;
    alpha_ax_hist_ring_reset(&st, 16u + (uint32_t)8u, 64u + (uint32_t)(8u * 8u));
    acc ^= alpha_ax_hist_ring_step(&st, sample, sizeof(sample), (uint32_t)8u);
    if (alpha_ax_hist_ring_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_hist_ring_fold_window(&st, 0u, 7u);
  }
  {
    alpha_ax_lease_map_ctx_t st;
    alpha_ax_lease_map_reset(&st, 16u + (uint32_t)9u, 64u + (uint32_t)(9u * 8u));
    acc ^= alpha_ax_lease_map_step(&st, sample, sizeof(sample), (uint32_t)9u);
    if (alpha_ax_lease_map_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_lease_map_fold_window(&st, 0u, 7u);
  }
  {
    alpha_ax_iov_packer_ctx_t st;
    alpha_ax_iov_packer_reset(&st, 16u + (uint32_t)10u, 64u + (uint32_t)(10u * 8u));
    acc ^= alpha_ax_iov_packer_step(&st, sample, sizeof(sample), (uint32_t)10u);
    if (alpha_ax_iov_packer_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_iov_packer_fold_window(&st, 0u, 7u);
  }
  {
    alpha_ax_backpressure_ema_ctx_t st;
    alpha_ax_backpressure_ema_reset(&st, 16u + (uint32_t)11u, 64u + (uint32_t)(11u * 8u));
    acc ^= alpha_ax_backpressure_ema_step(&st, sample, sizeof(sample), (uint32_t)11u);
    if (alpha_ax_backpressure_ema_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_backpressure_ema_fold_window(&st, 0u, 7u);
  }
  {
    alpha_ax_frame_pacing_ctx_t st;
    alpha_ax_frame_pacing_reset(&st, 16u + (uint32_t)12u, 64u + (uint32_t)(12u * 8u));
    acc ^= alpha_ax_frame_pacing_step(&st, sample, sizeof(sample), (uint32_t)12u);
    if (alpha_ax_frame_pacing_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_frame_pacing_fold_window(&st, 0u, 7u);
  }
  {
    alpha_ax_epoch_window_ctx_t st;
    alpha_ax_epoch_window_reset(&st, 16u + (uint32_t)13u, 64u + (uint32_t)(13u * 8u));
    acc ^= alpha_ax_epoch_window_step(&st, sample, sizeof(sample), (uint32_t)13u);
    if (alpha_ax_epoch_window_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_epoch_window_fold_window(&st, 0u, 7u);
  }
  {
    alpha_ax_audit_ledger_ctx_t st;
    alpha_ax_audit_ledger_reset(&st, 16u + (uint32_t)14u, 64u + (uint32_t)(14u * 8u));
    acc ^= alpha_ax_audit_ledger_step(&st, sample, sizeof(sample), (uint32_t)14u);
    if (alpha_ax_audit_ledger_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_audit_ledger_fold_window(&st, 0u, 7u);
  }
  {
    alpha_ax_burst_shaper_ctx_t st;
    alpha_ax_burst_shaper_reset(&st, 16u + (uint32_t)15u, 64u + (uint32_t)(15u * 8u));
    acc ^= alpha_ax_burst_shaper_step(&st, sample, sizeof(sample), (uint32_t)15u);
    if (alpha_ax_burst_shaper_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_burst_shaper_fold_window(&st, 0u, 7u);
  }
  {
    alpha_ax_drain_tracker_ctx_t st;
    alpha_ax_drain_tracker_reset(&st, 16u + (uint32_t)16u, 64u + (uint32_t)(16u * 8u));
    acc ^= alpha_ax_drain_tracker_step(&st, sample, sizeof(sample), (uint32_t)16u);
    if (alpha_ax_drain_tracker_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_drain_tracker_fold_window(&st, 0u, 7u);
  }
  {
    alpha_ax_lane_arbiter_ctx_t st;
    alpha_ax_lane_arbiter_reset(&st, 16u + (uint32_t)17u, 64u + (uint32_t)(17u * 8u));
    acc ^= alpha_ax_lane_arbiter_step(&st, sample, sizeof(sample), (uint32_t)17u);
    if (alpha_ax_lane_arbiter_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_lane_arbiter_fold_window(&st, 0u, 7u);
  }
  {
    alpha_ax_congestion_pid_ctx_t st;
    alpha_ax_congestion_pid_reset(&st, 16u + (uint32_t)18u, 64u + (uint32_t)(18u * 8u));
    acc ^= alpha_ax_congestion_pid_step(&st, sample, sizeof(sample), (uint32_t)18u);
    if (alpha_ax_congestion_pid_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_congestion_pid_fold_window(&st, 0u, 7u);
  }
  {
    alpha_ax_splice_window_ctx_t st;
    alpha_ax_splice_window_reset(&st, 16u + (uint32_t)19u, 64u + (uint32_t)(19u * 8u));
    acc ^= alpha_ax_splice_window_step(&st, sample, sizeof(sample), (uint32_t)19u);
    if (alpha_ax_splice_window_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_splice_window_fold_window(&st, 0u, 7u);
  }
  {
    alpha_ax_quorum_gate_ctx_t st;
    alpha_ax_quorum_gate_reset(&st, 16u + (uint32_t)20u, 64u + (uint32_t)(20u * 8u));
    acc ^= alpha_ax_quorum_gate_step(&st, sample, sizeof(sample), (uint32_t)20u);
    if (alpha_ax_quorum_gate_rebalance(&st, 128u, &cred) == 0) {
      acc ^= cred;
    }
    acc ^= alpha_ax_quorum_gate_fold_window(&st, 0u, 7u);
  }
  return acc;
}


int alpha_edge_admit_policy(const h2_wire_policy_t *pol,
                            size_t origin_guard_bytes,
                            uint32_t deploy_tier) {
  size_t prehop_cap;
  size_t prehop_req;
  if (!pol || !h2_shared_policy_basic_valid(pol)) {
    return -1;
  }
  if (!alpha_ax_slab_pool_gate(pol) || !alpha_ax_pacing_tier_gate(pol)) {
    return -1;
  }
  prehop_cap = alpha_edge_outbound_prehop_cap(pol, origin_guard_bytes);
  prehop_req = alpha_edge_required_prehop_sla(pol, deploy_tier);
  return (prehop_cap >= prehop_req) ? 0 : -1;
}
