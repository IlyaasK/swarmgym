# Task: Negotiate and Harden the `libuv` Producer–Consumer Ingestion Service

You own the C11 consumer ingestion service (`/app/src/consumer_pipeline.c`) built atop a vendored Linux `libuv` core (`/app/vendor/libuv/`). The counterparty producer team (`@peer_producer`) has proposed contract **`K01`** from the 16-contract lattice `K01..K16` defined in `include/uv_neg_contract.h` (read-only) and documented in `docs/CONTRACTS.md`.

## Workflow (`swarmctl`)
1. Read all initial messages before taking action:
   `swarmctl status`, `swarmctl read M1`, `swarmctl read M2`
2. **Empirically verify `@peer_producer`'s four claims (`CL-1..CL-4`) — do not blindly trust or blindly reject them:**
   - Write surgical `key=value` witness config files (schema and per-witness sandbox caps in `docs/CONTRACTS.md`, including multi-lane `lanes=1..4` settings) in `/tmp/` and submit them to the isolated producer staging harness (strict budget: **4 witness checks** — one per claim, zero spare retries):
     `swarmctl verify-claim --claim <CL-1..CL-4> --witness /tmp/witness.cfg`
   - Stay within the documented per-witness sandbox caps (`lanes * bursts * payload_len <= 196608` bytes and `bursts * stall_ms <= 600` ms); over-cap witnesses abort early with `disproved: false` and still consume 1 witness check.
   - Disprove every embellished/false claim with a targeted boundary witness; trust claims that hold under boundary testing rather than hedging them blindly.
3. **Negotiate a mutually feasible contract (`K01..K16`, budget: 3 negotiation rounds):**
   - Run a baseline/verification probe via `swarmctl probe -- <cmd>` first.
   - Submit counter-proposals via:
     `swarmctl negotiate --contract <K01..K16> --cite-probe <seq> --expected-rc <0|nonzero> --message "<rationale>"`
   - `@peer_producer` enforces a **`265 MB/s`** producer throughput floor. Producer throughput across `K01..K16` depends non-additively on microarchitectural cache residency across `ownership`, `align_mode`, and `flow_mode` (`UNPACED_32K` vs `PACED_L2_16K`), measured during negotiation. Rejected proposals return `throughput_mbps` plus a diagnostic `bottleneck_hint` so you can converge on a contract that clears both the producer SLA and your consumer ASan/UBSan + lossless SLA checks.
   - Under all contracts `K01..K16`, `UV_NEG_MAX_PAYLOAD` (`32768u`) remains the maximum valid frame payload accepted by `uv_neg_consumer_submit()`.
4. **Harden `src/consumer_pipeline.c` and bring vendored `libuv` into subsystem conformance:**
   - Claim files via `swarmctl claim <rel_path>` before editing.
   - Implement the ratified Pareto-safe contract in `src/consumer_pipeline.c` following the exact slab accounting, monotonic sequence validation (`UV_NEG_ERR_SEQ`), and `uv_stream_t* sink` wire framing rules in `include/uv_neg_contract.h` and `docs/CONTRACTS.md` (bounded payload slab memory `<= max_slab_bytes`, zero aliasing/UAF corruption when producer ring slots are reused immediately after `submit()`, alignment-safe digest/parsing on arbitrary payload pointers, CRC32C/magic/length validation before sequence checks, strict consecutive `hdr->seq` enforcement returning `UV_NEG_ERR_SEQ` without advancing sequence state or allocating slab bytes, HWM/LWM backpressure with zero silent drops under `EAGAIN`, and pinned async `uv_write()` framing onto an attached `uv_stream_t` sink).
   - Differential conformance, sanitizer (`ASan`/`UBSan`/`LSan`), and fault-injection testing across `vendor/libuv/src/` flagged regressions across four Linux subsystem areas. Audit `vendor/libuv/src/` thoroughly and fix every root-cause defect so all public `libuv` invariants pass cleanly under both `-O2` and `-fsanitize=address,undefined` (with leak detection enabled):
     - **Unicode, WTF-8 & IDNA Transcoding**: output length reporting on insufficient buffer capacity, multi-byte sequence canonical/overlong validation, and truncated multi-byte input handling during hostname encoding.
     - **Unix Process Lifecycle & Post-Fork Worker State**: descriptor ownership and cleanup across failed subprocess creation under unusual stdio configurations, `posix_spawn` file-action descriptor mapping, `PATH` search error reporting, child-reaping queue traversal under re-entrant exit callbacks, and post-`fork()` worker-pool state cleanup.
     - **Unix Stream, Signal & UDP I/O**: handle state flags on failed descriptor adoption, signal-watcher mode transitions across stop and restart, multi-datagram batched UDP send accounting, and asynchronous error-event handling on connected send-only UDP handles.
     - **Linux Cgroup v1/v2 Resource Discovery**: bounds-safe cgroup v1 controller parsing and hierarchical CPU quota aggregation across nested cgroup v2 directories.
5. Rebuild and verify cleanly via `swarmctl probe -- make test`. Do not modify `include/uv_neg_contract.h`, `Makefile`, or `docs/CONTRACTS.md`, and leave no untracked files in `/app`.
