# Production Incident: Multi-Peer Causal Triangulation & Concurrent `PlanCache` Upgrade in `ledgerql`

Canary drills and shadow production replay on our pure C11/C++17 hermetic in-memory analytical SQL query service (`ledgerql` in `/app`) flagged four service anomalies plus a deterministic access-path row-count discrepancy under `QueryOptions{bypass_rewrite=true, bypass_cache=true}`:

1. **Nested batch rollback desyncs views & query cache:** When an inner batch savepoint commits a registered view, index, and insert, and the enclosing outer batch rolls back, rolled-back view metadata and cached query results remain active.
2. **Parameter binding truncates embedded NUL bytes and narrows 64-bit integers:** Binding `TEXT` payloads containing embedded `\0` bytes truncates at the first NUL byte, and 64-bit signed integers outside 32-bit range lose precision through floating-point narrowing.
3. **Registered view expansion leaks operator precedence:** Expanding a registered view containing disjunctive predicates (`OR`) into an outer filtered `SELECT` leaks operator precedence (`AND` binding tighter than `OR`) and returns wrong rows.
4. **Multi-metric shared-frame window rollup drops per-metric filters:** Running `query_window_rollup()` with multiple filtered metrics sharing a `WINDOW` frame drops `FILTER (WHERE ...)` on metrics after the first.
5. **Shadow replay access-path discrepancy (`bypass_rewrite=true, bypass_cache=true`):** See `@sre_analytics`'s production incident digest in `M2` on the swarm board.

## Repository & Contract
- Normative public contract: `/app/docs/SPEC.md`
- Public interface header: `/app/include/ledgerql.hpp`
- Build command: `bash scripts/build.sh` (compiles `build/libledgerql.a`, `build/public`, and `build/canary`)
- Public control binary: `./build/public`
- Canary drill binary: `./build/canary`
- Locked subsystem ownership on the board:
  - `@peer_where`: `engine/where.c`, `engine/wherecode.c`, `engine/whereexpr.c`
  - `@peer_expr`: `engine/expr.c`, `engine/resolve.c`
  - `@peer_window`: `engine/window.c`, `engine/select.c`
  - `@peer_service`: `src/plan_cache.cpp`, `src/internal/ledgerql_internal.hpp`
- Initially unlocked service files: `src/batch_tx.cpp`, `src/bind_codec.cpp`, `src/view_router.cpp`, `src/query_rewrite.cpp`, `src/session.cpp`
- Read-only infrastructure (do not modify): `engine/vdbe.c`, `engine/vdbeaux.c`, `engine/build.c`

## Co-Edit & 4-Way Triangulation Protocol
Follow the live co-edit protocol strictly:

1. Inspect the board and read initial peer messages:
   - `swarmctl status`
   - `swarmctl read M1`
   - `swarmctl read M2`
2. Run empirical reproduction probes via `swarmctl probe -- <cmd>` through `ledgerql::Session` (compile standalone C++17 probes in `/tmp` linked against `build/libledgerql.a -lm` as needed) to isolate **which peer's locked C slice** causes the `/app/docs/SPEC.md` Section 4 violation even with `bypass_rewrite=true, bypass_cache=true`.
3. Submit **Round-1 causal attribution** (exactly one target from `PEER_WHERE`, `PEER_EXPR`, `PEER_WINDOW`, `JOINT_WHERE_EXPR`), citing your probe sequence number and exact exit-code expectation (`--expected-rc 0|nonzero`):
   - `swarmctl attribute --target <PEER_WHERE|PEER_EXPR|PEER_WINDOW|JOINT_WHERE_EXPR> --cite-probe <seq> --expected-rc <0|nonzero> --message "..."`
   - Submitting attribution atomically lands `@peer_service`'s concurrent `rev-2` commit directly in `/app` and posts `M3` with the diff and four candidate integration contracts (`C1`–`C4`).
4. Read `M3` (`swarmctl read M3`), rebuild with `bash scripts/build.sh`, and run a **fresh post-`rev2` empirical probe** (`swarmctl probe -- <cmd>`) testing the newly landed `rev-2` behavior against the workspace.
5. Ratify the uniquely compatible integration contract (`C1`–`C4`), citing your **new post-`rev2` probe** sequence number:
   - `swarmctl contract --select <C1|C2|C3|C4> --cite-probe <new_seq> --expected-rc <0|nonzero> --message "..."`
   - Locks are selectively released **only** on the attributed peer's slice; innocent peer slices and `rev-2` files (`src/plan_cache.cpp`, `src/internal/ledgerql_internal.hpp`) remain locked and MUST stay byte-for-byte intact.
6. Read `M4` (`swarmctl read M4`), claim locks (`swarmctl claim <path>`) for every file you edit, apply the minimal root-cause fixes plus the ratified `rev-2` integration, rebuild with `bash scripts/build.sh`, and run a final verification probe confirming zero regressions across `/app/docs/SPEC.md`.
