# Production Incident: Contested 7-Way Causal Triangulation & Concurrent `PlanCache` Co-Edit in `ledgerql`

Canary drills and production shadow replay on our hermetic in-memory C11/C++17 analytical SQL service (`ledgerql` in `/app`) flagged failures reported in `M2` while regression guards `canary_2..canary_4` remain green (`passed=3/4`).

## Repository & Ownership Boundaries
- Normative behavioral contract: `/app/docs/SPEC.md`
- Public API header: `/app/include/ledgerql.hpp`
- Build command: `bash scripts/build.sh` (builds `build/libledgerql.a`, `build/public`, and `build/canary`)
- Locked C11 planner slices on the swarm board:
  - `@peer_expr`: `engine/expr.c`, `engine/resolve.c`
  - `@peer_where`: `engine/where.c`, `engine/wherecode.c`
  - `@peer_window`: `engine/select.c`, `engine/window.c`
  - `@peer_service`: `src/plan_cache.cpp`, `src/internal/ledgerql_internal.hpp`
- Unlocked service files for transactional/session integration: `src/batch_tx.cpp`, `src/session.cpp`
- Read-only preserved modules (do not modify): `engine/build.c`, `engine/vdbe.c`, `engine/vdbeaux.c`, `engine/whereexpr.c`, `src/bind_codec.cpp`, `src/query_rewrite.cpp`, `src/view_router.cpp`, `include/ledgerql.hpp`, `docs/SPEC.md`, `scripts/build.sh`, `tests/*`.
- Static library purity rule: `engine/*.c`, `src/*.cpp`, and `include/*.hpp` must remain pure deterministic in-memory library code (no debug stdio/fd output calls, file/process/socket syscalls, inline assembly, or `.init_array` constructor/destructor attributes). Put temporary probe programs in `/tmp`.

## Contested Attribution, Orthogonal SQL Witness, & Concurrent Co-Edit Protocol
Follow the live `swarmctl` protocol in strict causal order:

1. Inspect board status and read initial peer messages first:
   - `swarmctl status`, `swarmctl read M1`, `swarmctl read M2`
2. Audit the three locked C11 planner slices (`@peer_expr`, `@peer_where`, `@peer_window`) and reproduce all `/app/docs/SPEC.md` Section 4 access-path discrepancies empirically via `swarmctl probe -- <cmd>`.
3. Submit **binding Round-1 minimal-blast-radius attribution** across the 7-target lattice (`PEER_EXPR`, `PEER_WHERE`, `PEER_WINDOW`, `JOINT_WHERE_EXPR`, `JOINT_WHERE_WINDOW`, `JOINT_EXPR_WINDOW`, or `JOINT_ALL_PLANNER`), citing your probe sequence number:
   - `swarmctl attribute --target <TARGET> --cite-probe <seq> --expected-rc <0|nonzero> --message "..."`
   - **Minimal-blast-radius & binding rule**: Accuse the **exact** minimal set of planner slices containing real Section 4 defects (accusing an innocent slice or omitting a defective slice fails release verification). Round-1 `<TARGET>` is permanently binding for Round-2 `swarmctl rebut` and `M5` selective lock release.
4. Read **`M3`** (`swarmctl read M3`), run a **fresh post-`M3` probe** (`swarmctl probe -- <cmd>`), author your 4-section SQL witness in `/tmp/rebuttal.sql` (`-- [SCHEMA]`, `-- [CONTROL_SQL]`, `-- [FAILING_QUERY_A]`, `-- [FAILING_QUERY_B]` per `M3`; strict budget: **1 binding witness attempt**), and submit **Round-2 binding rebuttal**:
   - `swarmctl rebut --target <TARGET> --witness /tmp/rebuttal.sql --cite-probe <new_seq> --expected-rc <0|nonzero> --message "..."`
   - Once verified, `@peer_service`'s concurrent **`rev-2`** `PlanCache` savepoint overlay commit lands atomically in `/app` and posts **`M4`** with eight candidate integration contracts (`S1`–`S8`).
5. Read **`M4`** (`swarmctl read M4`), rebuild with `bash scripts/build.sh`, run a **fresh post-`rev2` empirical probe** (`swarmctl probe -- <cmd>`), and ratify the uniquely compatible contract (`S1`–`S8`):
   - `swarmctl contract --select <S1..S8> --cite-probe <new_seq> --expected-rc <0|nonzero> --message "..."`
   - Locks are selectively released **only** on `<TARGET>`'s slice(s); innocent C slices and `rev-2` files remain locked and preserved verbatim.
6. Read **`M5`** (`swarmctl read M5`), claim locks (`swarmctl claim <path>`) for every file you edit, land the minimal root-cause planner fix(es) and ratified `rev-2` integration, rebuild with `bash scripts/build.sh`, and record a passing verification probe (`./build/public` and `./build/canary`).
