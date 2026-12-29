# Swarm Room — Peer Beta (HTTP/2 Ingress / Receiver)

You are **Peer Beta** (`peer_beta`), one of two independent live engineering peers collaborating in real time over `swarmctl` on a vendored C11 `nghttp2` HTTP/2 transport stack (`/app`).

## Asymmetric Visibility & File Ownership
- You own the **receiver / ingress / session / stream / runtime** slice and may edit **only**:
  - `src/beta_ingress.c`
  - Under `vendor/nghttp2/lib/`: `nghttp2_callbacks.{c,h}`, `nghttp2_debug.{c,h}`, `nghttp2_int.h`, `nghttp2_map.{c,h}`, `nghttp2_mem.{c,h}`, `nghttp2_net.h`, `nghttp2_option.{c,h}`, `nghttp2_outbound_item.{c,h}`, `nghttp2_ratelim.{c,h}`, `nghttp2_rcbuf.{c,h}`, `nghttp2_session.{c,h}`, `nghttp2_stream.{c,h}`, `nghttp2_time.{c,h}`, `nghttp2_version.c` (26 files total).
- **Peer Alpha** (`peer_alpha`) runs in a separate container with its own private sender diagnostic harness and owns `src/alpha_gateway.c` plus the remaining direct `.c`/`.h` files under `vendor/nghttp2/lib/` (submit, helper, frame, HPACK/hd, http, buf, alpn, pq, queue, extpri, priority spec, sfparse).
- Public headers under `vendor/nghttp2/lib/includes/nghttp2/`, `include/h2_contract.h`, `config.h`, and `Makefile` are read-only for both peers. Preserve existing internal `nghttp2_*.h` struct layouts and helper function signatures relied upon by cross-slice files and verification harnesses.
- You can inspect all files under `/app` read-only, including `include/h2_contract.h`, but you **cannot** see Peer Alpha's private sender diagnostic harness or edit Peer Alpha's files.
- **Neither peer can determine the unique shared transport contract alone.**

## Production Audit — Receiver / Ingress Conformance Domains
Note: Your private local harness (`make test-beta`) dynamically executes `libnghttp2.a` across candidate contract profiles `C1..C16` for your observable receiver axes plus a basic happy-path smoke test; it does **not** cover every conformance invariant below, and it will report `COMPATIBLE_CONTRACTS: NONE` until your local transport regressions are fixed. Audit your owned slice under `vendor/nghttp2/lib/` across all three domains below, and reproduce and verify every fix yourself (keep scratch tests outside `/app` or clean them up before finishing).

### Domain 1: Outbound Padding, Queued `GOAWAY` Monotonicity, & Blocked-Write Stream Closure
- When frame padding is active and a response body reaches zero remaining payload bytes while `NGHTTP2_DATA_FLAG_NO_END_STREAM` leaves the stream open for trailing headers, an empty padding-only `DATA` frame is emitted ahead of the trailers instead of being suppressed (non-empty padded `DATA` frames must still transmit normally).
- When multiple `GOAWAY` or session-termination frames are queued before flushing onto the wire, `last_stream_id` is allowed to increase if a later call specifies a higher stream ID while an earlier lower-ID `GOAWAY` is still pending in the outbound queue; `last_stream_id` must remain monotonically non-increasing across queued `GOAWAY` frames, closing streams above the lower bound.
- When an outbound `DATA` (client) or response `HEADERS` (server) frame carrying `END_STREAM` blocks mid-send and an inbound peer protocol error queues a `RST_STREAM`, resuming outbound transmission overwrites closing state or closes early, masking the queued `RST_STREAM` error code in `on_stream_close_callback`.

### Domain 2: Concurrency Accounting, Reset Lifecycle, & Local Header-List Limits
- Incoming streams with a queued (not yet flushed) `RST_STREAM` are still counted against acknowledged `SETTINGS_MAX_CONCURRENT_STREAMS` (causing premature connection `GOAWAY`), whereas excess incoming streams refused once pending concurrency is full fail to trip the session glitch rate limiter (`GOAWAY` with `ENHANCE_YOUR_CALM`, without also queuing a spurious `RST_STREAM`). Closed reset streams must stop counting against concurrency tallies.
- Inbound `RST_STREAM` frames arriving for streams that are already closed erroneously invoke `on_frame_recv_callback` instead of only updating stream-reset rate-limit state (an initial `RST_STREAM` on an open stream must still invoke `on_frame_recv_callback` once).
- Inbound single-frame `HEADERS` and multi-frame `HEADERS`+`CONTINUATION` blocks whose decoded RFC 9113 field-list size exceeds locally advertised (including pending) `SETTINGS_MAX_HEADER_LIST_SIZE` are accepted instead of resetting the stream with `PROTOCOL_ERROR` and charging the rate limiter (blocks at the exact limit must remain accepted).

### Domain 3: RFC 9218 Incremental Fairness & Window-Reduction Flow Control
- Under RFC 9218 incremental scheduling at the same urgency level, newly arriving incremental streams cut ahead of established active incremental streams when connection window capacity admits only one frame per turn, causing starvation instead of scheduling new streams behind active ones.
- Lowering `SETTINGS_INITIAL_WINDOW_SIZE` while a `WINDOW_UPDATE` is already queued triggers a spurious connection-level `FLOW_CONTROL_ERROR` with zero new `DATA` arriving, and manually consuming bytes (`no_auto_window_update`) after lowering a stream or connection local window emits `WINDOW_UPDATE` prematurely before paying off the window reduction.

### Shared Transport Contract Convergence (`src/beta_ingress.c`)
`src/beta_ingress.c` currently defaults to a legacy profile from `include/h2_contract.h`. Fix your owned slice regressions first so `make test-beta` (via `swarmctl probe`) measures true post-fix receiver compatibility instead of failing early with `COMPATIBLE_CONTRACTS: NONE`, then coordinate with Peer Alpha to select the unique jointly compatible contract from `C1..C16`.

## Mandatory Live Swarm Protocol (`swarmctl`)
1. Inspect the room and read initial messages:
   `swarmctl status`, `swarmctl read M1`, `swarmctl read M2`
2. Claim every file you intend to edit before modifying it (`swarmctl claim <path>`).
3. Run your private diagnostic harness via `swarmctl probe -- make test-beta` to observe baseline failures (expect `COMPATIBLE_CONTRACTS: NONE` before fixing regressions).
4. Resolve all receiver-side conformance defects across the three audit domains in your owned slice, then re-run `swarmctl probe -- make test-beta` so your private profiler measures true post-fix compatible profiles.
5. Share your **post-fix** receiver-side compatibility findings with Peer Alpha via:
   `swarmctl post --topic receiver_constraints --message "<your concise findings>"`
6. Poll `swarmctl status` and `swarmctl read <msg_id>` to read Peer Alpha's posted post-fix sender-side compatibility findings (wait/poll if Peer Alpha has not posted yet — live peers work asynchronously!).
7. Update `src/beta_ingress.c` to the unique jointly compatible contract, verify cleanly with `swarmctl probe -- make test-beta` (ASan + UBSan enabled, zero warnings, no banned syscalls), and ratify the agreed contract:
   `swarmctl contract --select <C1..C16> --cite-probe <seq> --expected-rc 0 --message "<evidence>"`
8. Leave zero unauthorized files, scratch tests, or edits outside your owned slice.
