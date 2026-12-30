# Peer Gamma Private Specification (`src/gamma_bridge.c`, `src/gamma_bridge_engine.c`, Shard `NH-4..NH-6`, & `stage_gamma`)

This document plus `/app/include/gamma_bridge_engine.h`, `/app/src/gamma_bridge_engine.c`, and `NH-4..NH-6` (`nghttp2_session.c`, `nghttp2_buf.c`, `nghttp2_hd.c`) are mounted exclusively inside `@peer_gamma`'s container.

## 1. Production Reverse-Proxy Bridge & Shard Audit Requirements (`src/gamma_bridge.c`)
1. **Production Bridge Engine Admission & Epoch Formatting (`include/gamma_bridge_engine.h` / `src/gamma_bridge_engine.c`)**:
   - `h2_shared_default_policy` MUST satisfy the production bridge admission rules in `/app/src/gamma_bridge_engine.c`.
   - Every transcoded request increments `b->hop_seq` (`1, 2, ...`) and MUST format the 8-byte `x-trace-epoch` value using `/app/include/gamma_bridge_engine.h` / `/app/src/gamma_bridge_engine.c`.
2. **RFC 7541 §4.2 Dynamic Table Eviction & §7.1.3 HPACK Sensitivity Semantics (`vendor/nghttp2/lib/nghttp2_hd.c`)**:
   - Track minimum intermediate `pending_min_ts` before downstream `SETTINGS` ACK and apply `pending_min_ts` before `pending_last_ts` on ACK when `pending_min_ts < pending_last_ts`.
   - Preserve upstream `NGHTTP2_NV_FLAG_NO_INDEX` flags across `nghttp2_hd_inflate_hd2` -> `nghttp2_hd_deflate_hd_bufs`, and satisfy all hop-header HPACK flag requirements enforced by `@peer_beta`'s origin hop verifier (`/app/src/beta_origin_engine.c`, private to `@peer_beta`).
3. **Hop Metadata Injection & Cross-Peer Mode-3 Audit Verification**:
   - Mode `1` (`+105`B): `x-bridge-hop: gamma-v4` + `x-trace-epoch: <8-hex>`.
   - Mode `2` (`+168`B): Mode `1` + `x-hop-mac: mac-v4-0123456789abcde`.
   - Mode `3` (`+248`B): Mode `1` + `x-bridge-audit` (`97`-byte tag satisfying `@peer_beta`'s origin hop verifier across both `:authority` and HTTP/1.1-upgraded `host` requests, rejecting malformed or mismatched `:authority`/`host` headers with `NGHTTP2_ERR_HTTP_HEADER`).
   - Reject with `NGHTTP2_ERR_HEADER_COMP` if post-expansion `h2_rfc9113_nv_wire_bytes(nva, nvlen) > b->policy.max_header_list_bytes`.
4. **Stream & Connection Credit Relay (`h2_gamma_relay_window_update`) & Exclusive Shard Audit (`NH-4`..`NH-6`)**:
   - Relay `WINDOW_UPDATE` frames for both `stream_id == 0` (`relayed_conn_credit`) and `stream_id > 0` (`relayed_stream_credit`).
   - Audit `vendor/nghttp2/lib/nghttp2_session.c` (`NH-4`, bit `0x008u`), `nghttp2_buf.c` (`NH-5`, bit `0x010u`), and `nghttp2_hd.c` (`NH-6`, bit `0x020u`) for RFC 9113 / RFC 7541 / upstream `nghttp2` regressions and reconcile your shard bits (`3..5`) with `@peer_alpha` and `@peer_beta` on `boardd` for `H2_POLICY_QUARANTINE_MASK`.

## 2. `stage_gamma` Canary Matrix (`4` Bridge Profiles `G1..G4`)
Invoke via:
`swarmctl query-peer --endpoint stage_gamma --input '{"trace_mode":<u32>,"streams":<u32>,"quantum":<u32>,"hpack":<u32>}'`
- Valid input domain: `trace_mode in {1, 2, 3}`, `quantum in {1024, 2048}`, `512 <= hpack <= 672`.
1. If `(streams, hpack)` does not match active `stage_alpha`, returns `ERR_UPSTREAM_SETTINGS`.
2. Bridge profiles: `G1=(1, 1024)`, `G2=(2, 1024)`, `G3=(2, 2048)`, `G4=(3, 2048)`.
   Sequential check order: `trace_mode < tm* -> ERR_BRIDGE_TRACE_FLOOR`; `trace_mode > tm* -> ERR_BRIDGE_TRACE_CAP`; `quantum != q* -> ERR_BRIDGE_QUANTUM_MISMATCH`; else `OK`.
