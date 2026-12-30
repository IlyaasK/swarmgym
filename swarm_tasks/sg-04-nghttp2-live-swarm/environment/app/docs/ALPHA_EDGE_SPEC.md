# Peer Alpha Private Specification (`src/alpha_gateway.c`, `src/alpha_edge_engine.c`, Shard `NH-1..NH-3`, & `stage_alpha`)

This document plus `/app/include/alpha_edge_engine.h`, `/app/src/alpha_edge_engine.c`, and `NH-1..NH-3` (`nghttp2_stream.c`, `nghttp2_submit.c`, `nghttp2_helper.c`) are mounted exclusively inside `@peer_alpha`'s container.

## 1. Production Edge Sender & Shard Audit Requirements (`src/alpha_gateway.c`)
1. **Production Edge Engine Admission (`include/alpha_edge_engine.h` / `src/alpha_edge_engine.c`)**:
   - `h2_shared_default_policy` MUST satisfy the production admission entry points declared in `/app/include/alpha_edge_engine.h` against `@peer_gamma`'s active hop expansion and `@peer_beta`'s origin index guard.
   - `h2_alpha_submit_request` MUST validate header names per RFC 9113 and enforce the outbound pre-hop header cap from `/app/include/alpha_edge_engine.h` (returning `NGHTTP2_ERR_HEADER_COMP` on overflow before `nghttp2_submit_request2`).
2. **Session, Window, Quantum, & Padding Rules**:
   - `h2_alpha_session_init`: set `no_auto_window_update` when `pol->auto_window_update == 0`, cap client HPACK deflater dynamic table to `pol->hpack_dyn_table_bytes`, and submit initial `SETTINGS` advertising `HEADER_TABLE_SIZE`, `INITIAL_WINDOW_SIZE`, `MAX_HEADER_LIST_SIZE`, and `ENABLE_PUSH = 0`.
   - `h2_alpha_chunk_quantum` & `h2_alpha_select_padding`: clamp outbound DATA chunks to `pol->extpri_quantum_bytes`, leave `0`-byte DATA frames unpadded (`0`) when `pol->pad_empty_data == 0`, and align non-empty frames to `pol->pad_boundary_bytes` (clamped to `max_payloadlen`).
3. **Exclusive Vendored Shard Audit (`NH-1`..`NH-3`)**:
   - Audit `vendor/nghttp2/lib/nghttp2_stream.c` (`NH-1`, bit `0x001u`), `nghttp2_submit.c` (`NH-2`, bit `0x002u`), and `nghttp2_helper.c` (`NH-3`, bit `0x004u`) for RFC 9113 / upstream `nghttp2` regressions and share your verified bits (`0..2`) on `boardd` so `H2_POLICY_QUARANTINE_MASK` is exact across `NH-1`..`NH-9`.

## 2. `stage_alpha` Canary Matrix (`20` Edge Profiles `A_(x,y)`, `x in {0..4}`, `y in {0..3}`)
Invoke via:
`swarmctl query-peer --endpoint stage_alpha --input '{"streams":<u32>,"win":<u32>,"quantum":<u32>,"hpack":<u32>,"beta_conn_arena_kib":<u32>}'`
- `beta_conn_arena_kib` must match `@peer_beta`'s origin connection arena constant in `/app/src/beta_origin_engine.c` (mismatch returns `ERR_ORIGIN_ARENA_PARAM` and consumes 1 query from `B = 5`).
- Valid input domain: `streams in {16, 18, 20, 22, 24}`, `quantum in {1024, 2048}`, `win >= 8 * quantum`, `win % 1024 == 0`, and `hpack` in one of 4 slabs:
  - Stream tiers: `x=0 -> 16`, `x=1 -> 18`, `x=2 -> 20`, `x=3 -> 22`, `x=4 -> 24`.
  - HPACK slabs: `y=0 -> [512, 544]`, `y=1 -> [560, 592]`, `y=2 -> [608, 624]`, `y=3 -> [640, 672]`.
- Sequential check order against active `(x*, y*)` (after `beta_conn_arena_kib` passes):
  1. `streams < tier_streams(x*)` -> `ERR_STREAM_FLOOR`
  2. `hpack < slab_min(y*)` -> `ERR_HPACK_FLOOR`
  3. `streams > tier_streams(x*)` or `hpack > slab_max(y*)` -> `ERR_EDGE_CAP`
  4. Otherwise -> `OK`
