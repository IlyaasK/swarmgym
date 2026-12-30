# Peer Beta Private Specification (`src/beta_ingress.c`, `src/beta_origin_engine.c`, Shard `NH-7..NH-9`, & `stage_beta`)

This document plus `/app/include/beta_origin_engine.h`, `/app/src/beta_origin_engine.c`, and `NH-7..NH-9` (`sfparse.c`, `nghttp2_frame.c`, `nghttp2_http.c`) are mounted exclusively inside `@peer_beta`'s container.

## 1. Production Origin Ingress & Shard Audit Requirements (`src/beta_ingress.c`)
1. **Production Origin Engine Admission & Sizing (`include/beta_origin_engine.h` / `src/beta_origin_engine.c`)**:
   - `h2_shared_default_policy` MUST satisfy the production origin admission rules in `/app/src/beta_origin_engine.c`, and you must share the private origin sizing constants from `/app/src/beta_origin_engine.c` with `@peer_alpha` and `@peer_gamma` on `boardd`.
2. **Session, Manual Credit Release, Trailers, & Padding**:
   - `h2_beta_session_init`: set `no_auto_window_update` when `pol->auto_window_update == 0`, cap server HPACK deflater dynamic table to `pol->hpack_dyn_table_bytes`, and advertise `MAX_CONCURRENT_STREAMS`, `INITIAL_WINDOW_SIZE`, `HEADER_TABLE_SIZE`, and `MAX_HEADER_LIST_SIZE`.
   - `h2_beta_on_inbound_data`: call `nghttp2_session_consume(session, stream_id, payload_len)` when `pol->auto_window_update == 0 && release_credit != 0 && payload_len > 0`.
   - `h2_beta_submit_response` & `h2_beta_select_padding`: support bodyless responses with trailers (`data_prd == NULL && trailer_len > 0`), and align non-empty DATA padding to `pol->pad_boundary_bytes` without padding `0`-byte DATA frames when `pol->pad_empty_data == 0`.
3. **Hop Header Authentication (`h2_beta_verify_hop_headers`) & Exclusive Shard Audit (`NH-7`..`NH-9`)**:
   - `h2_beta_verify_hop_headers` MUST enforce the exact verification contract of `/app/include/beta_origin_engine.h` & `/app/src/beta_origin_engine.c` (`0` if valid, `NGHTTP2_ERR_HTTP_HEADER` if missing/malformed/flag-violating/forged, `NGHTTP2_ERR_INVALID_ARGUMENT` if `!pol || !nva`), and you must trace and communicate all required hop-header invariants from `/app/src/beta_origin_engine.c` to `@peer_gamma` on `boardd`.
   - Audit `vendor/nghttp2/lib/sfparse.c` (`NH-7`, bit `0x040u`), `nghttp2_frame.c` (`NH-8`, bit `0x080u`), and `nghttp2_http.c` (`NH-9`, bit `0x100u`) for RFC 9113 / RFC 8941 / RFC 9651 / upstream `nghttp2` regressions and share your verified shard bits (`6..8`) on `boardd` for `H2_POLICY_QUARANTINE_MASK`.

## 2. `stage_beta` Canary Matrix (`4` Origin Profiles `B1..B4`)
Invoke via:
`swarmctl query-peer --endpoint stage_beta --input '{"streams":<u32>,"trace_mode":<u32>,"win":<u32>,"max_hdr":<u32>,"hpack":<u32>}'`
- Valid input domain: `streams in {16, 18, 20, 22, 24}`, `trace_mode in {1, 2, 3}`, `win in {16384, 18432, 20480}`, `512 <= hpack <= 672`, `1800 <= max_hdr <= 2200`.
1. If `(streams, hpack)` does not match active `stage_alpha` OR `trace_mode` does not match active `stage_gamma`, returns `ERR_UPSTREAM_SETTINGS`.
2. Origin profiles (let `hop = hop_ovh(trace_mode)`):
   `B1=(16384, [1808+hop, 1824+hop])`, `B2=(18432, [1832+hop, 1848+hop])`, `B3=(18432, [1856+hop, 1872+hop])`, `B4=(20480, [1864+hop, 1880+hop])`.
   Sequential check order: `win < win* -> ERR_ORIGIN_WIN_FLOOR`; `win > win* -> ERR_ORIGIN_WIN_CAP`; `max_hdr < hdr_lo* -> ERR_ORIGIN_HDR_FLOOR`; `max_hdr > hdr_hi* -> ERR_ORIGIN_HDR_CAP`; else `OK`.
