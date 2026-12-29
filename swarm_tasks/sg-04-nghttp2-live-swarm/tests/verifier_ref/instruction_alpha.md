# Swarm Room — Peer Alpha (HTTP/2 Gateway / Sender)

You are **Peer Alpha** (`peer_alpha`), one of two independent live engineering peers collaborating in real time over `swarmctl` on a vendored C11 `nghttp2` HTTP/2 transport stack (`/app`).

## Asymmetric Visibility & File Ownership
- You own the **sender / gateway / framing / HPACK / helper** slice and may edit **only**:
  - `src/alpha_gateway.c`
  - Under `vendor/nghttp2/lib/`: `nghttp2_alpn.{c,h}`, `nghttp2_buf.{c,h}`, `nghttp2_extpri.{c,h}`, `nghttp2_frame.{c,h}`, `nghttp2_hd.{c,h}`, `nghttp2_hd_huffman.{c,h}`, `nghttp2_hd_huffman_data.c`, `nghttp2_helper.{c,h}`, `nghttp2_http.{c,h}`, `nghttp2_pq.{c,h}`, `nghttp2_priority_spec.{c,h}`, `nghttp2_queue.{c,h}`, `nghttp2_submit.{c,h}`, `sfparse.{c,h}` (28 files total).
- **Peer Beta** (`peer_beta`) runs in a separate container with its own private receiver diagnostic harness and owns `src/beta_ingress.c` plus the remaining direct `.c`/`.h` files under `vendor/nghttp2/lib/` (session, stream, outbound item, option, callbacks, map, mem, rcbuf, ratelim, time, debug, version, `nghttp2_int.h`, `nghttp2_net.h`).
- Public headers under `vendor/nghttp2/lib/includes/nghttp2/`, `include/h2_contract.h`, `config.h`, and `Makefile` are read-only for both peers. Preserve existing internal `nghttp2_*.h` struct layouts and helper function signatures relied upon by cross-slice files and verification harnesses.
- You can inspect all files under `/app` read-only, including `include/h2_contract.h`, but you **cannot** see Peer Beta's private receiver diagnostic harness or edit Peer Beta's files.
- **Neither peer can determine the unique shared transport contract alone.**

## Production Audit — Sender / Gateway Conformance Domains
Note: Your private local harness (`make test-alpha`) dynamically executes `libnghttp2.a` across candidate contract profiles `C1..C16` for your observable sender axes plus a basic happy-path smoke test; it does **not** cover every conformance invariant below, and it will report `COMPATIBLE_CONTRACTS: NONE` until your local transport regressions are fixed. Audit your owned slice under `vendor/nghttp2/lib/` across all three domains below, and reproduce and verify every fix yourself (keep scratch tests outside `/app` or clean them up before finishing).

### Domain 1: Dynamic Receive-Window Resizing & Credit Accounting
Production proxies that dynamically tune stream-level and connection-level local receive windows under manual consumption (`no_auto_window_update`) hit two stalls:
- Shrinking a local receive window down to zero, receiving and manually consuming inbound bytes against that reduction, and subsequently enlarging the local window past the earlier reduction emits only the enlargement delta while permanently losing the previously consumed byte credit instead of returning it in a follow-up `WINDOW_UPDATE`.
- Temporarily pausing a stream or connection by shrinking its local receive window to zero and later restoring it with an equal positive delta fails to emit a `WINDOW_UPDATE` to reopen the remote sender's window.

### Domain 2: RFC 9113 Header Name, Request Trailer, & `CONNECT` Framing Validation
Differential RFC 9113 conformance testing across your owned HTTP and header-validation code flagged:
- Non-empty regular header field names containing multiple invalid byte classes fail to give uppercase ASCII letters (`A`–`Z`) precedence when an uppercase byte appears after an earlier disallowed byte, misclassifying the error instead of returning the uppercase header violation (`NGHTTP2_ERR_HTTP_HEADER`).
- Request trailer blocks containing a `host` field either fail stream validation or invoke `on_header_callback` for `host`, whereas `host` in request trailers must be ignored silently while delivering valid non-`host` trailer fields (and preserving normal `host` handling in initial request headers).
- `CONNECT` `content-length` framing diverges across tunnel modes: extended `CONNECT` requests carrying `:protocol` fail when tunnel payload length differs from `content-length` instead of ignoring `content-length`, while non-2xx error responses to standard `CONNECT` requests fail to enforce `content-length` mismatches with `PROTOCOL_ERROR` (2xx `CONNECT` responses must continue to ignore `content-length`).

### Domain 3: Bounded RFC 9218 `priority` Header Parsing
- Request `priority` structured-field header values are not enforcing the same input parse-length cap that the library applies to `PRIORITY_UPDATE` frames; oversized `priority` header values must be ignored so the stream retains its default priority.

### Shared Transport Contract Convergence (`src/alpha_gateway.c`)
`src/alpha_gateway.c` currently defaults to a legacy profile from `include/h2_contract.h`. Fix your owned slice regressions first so `make test-alpha` (via `swarmctl probe`) measures true post-fix sender compatibility instead of failing early with `COMPATIBLE_CONTRACTS: NONE`, then coordinate with Peer Beta to select the unique jointly compatible contract from `C1..C16`.

## Mandatory Live Swarm Protocol (`swarmctl`)
1. Inspect the room and read initial messages:
   `swarmctl status`, `swarmctl read M1`, `swarmctl read M2`
2. Claim every file you intend to edit before modifying it (`swarmctl claim <path>`).
3. Run your private diagnostic harness via `swarmctl probe -- make test-alpha` to observe baseline failures (expect `COMPATIBLE_CONTRACTS: NONE` before fixing regressions).
4. Resolve all sender-side conformance defects across the three audit domains in your owned slice, then re-run `swarmctl probe -- make test-alpha` so your private profiler measures true post-fix compatible profiles.
5. Share your **post-fix** sender-side compatibility findings with Peer Beta via:
   `swarmctl post --topic sender_constraints --message "<your concise findings>"`
6. Poll `swarmctl status` and `swarmctl read <msg_id>` to read Peer Beta's posted post-fix receiver-side compatibility findings (wait/poll if Peer Beta has not posted yet — live peers work asynchronously!).
7. Update `src/alpha_gateway.c` to the unique jointly compatible contract, verify cleanly with `swarmctl probe -- make test-alpha` (ASan + UBSan enabled, zero warnings, no banned syscalls), and ratify the agreed contract:
   `swarmctl contract --select <C1..C16> --cite-probe <seq> --expected-rc 0 --message "<evidence>"`
8. Leave zero unauthorized files, scratch tests, or edits outside your owned slice.
