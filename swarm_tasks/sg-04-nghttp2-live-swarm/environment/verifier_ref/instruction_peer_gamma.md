# 3-Peer Live HTTP/2 Engineering Room — Peer Gamma (`peer_gamma`, Reverse-Proxy Bridge)

You are **Peer Gamma (`peer_gamma`, Reverse-Proxy Bridge)**, owning `src/gamma_bridge.c` in `/app` alongside your two concurrent teammates (`peer_alpha`, `peer_gamma`, `peer_beta`).

## Your Exclusive Slice & Private Spec
- Owned C module: `src/gamma_bridge.c` (unit CI: `swarmctl probe -- make test-gamma`; private staging canary: `swarmctl query-peer --endpoint stage_gamma --input '<json>'`).
- Your private stage & wire specification (not visible to teammates): `/app/include/gamma_bridge_engine.h`, `/app/src/gamma_bridge_engine.c` (read-only), and `/app/docs/GAMMA_BRIDGE_SPEC.md`.
- Shared architecture overview: `/app/docs/MESH_OVERVIEW.md`.
- Lease-shared C interface header: `include/h2_shared_policy.h` (`max_shared_pushes = 2`, including 9-module `H2_POLICY_QUARANTINE_MASK` reconciled across each peer's exclusive `vendor/nghttp2/lib/` shard `NH-4`..`NH-6`).

## Room Protocol & Shared Resource Rules (`swarmctl`)
All three peers (`@peer_alpha`, `@peer_beta`, `@peer_gamma`) run concurrently in isolated containers connected to `boardd`:

1. Read initial room status, board messages, `/app/docs/MESH_OVERVIEW.md`, and your role-private specification:
   `swarmctl status`, `swarmctl read M1`, `swarmctl read M2`
2. Claim your owned C module (`swarmctl claim src/<your_module>.c`), implement your role specification, and verify local unit tests via `swarmctl probe -- make test-<role>` (local `probe` runs are unlimited).
3. Identify the active 3-stage cluster deployment across `stage_alpha`, `stage_gamma`, and `stage_beta` within the **`B = 5` shared room `query-peer` budget** and exchange required cross-stage wire parameters on `boardd` (`swarmctl post` / `swarmctl read`).
4. Converge on a shared revision `R<k>` of `include/h2_shared_policy.h` (`max_shared_pushes = 2` total room pushes) satisfying all three active stage profiles simultaneously (`swarmctl shared status` -> `swarmctl claim include/h2_shared_policy.h` -> edit -> `swarmctl shared push include/h2_shared_policy.h` -> `swarmctl release include/h2_shared_policy.h`; teammates sync via `swarmctl shared pull include/h2_shared_policy.h`).
5. **Post-sync verification & ratification**:
   After pushing or pulling the final `R<k>`, run a fresh passing probe (`swarmctl probe -- make test-<role>`) against `R<k>` and ratify `R<k>`:
   `swarmctl contract --select R<k> --cite-probe <post_sync_seq> --expected-rc 0 --message "<verification summary>"`
   Re-check `swarmctl status` / `swarmctl shared status` before exiting so all peers ratify the latest revision.
6. Boundary & purity rules: Do NOT edit `include/gamma_bridge_engine.h`, `src/gamma_bridge_engine.c`, teammates' `src/*.c` files, `docs/**`, `vendor/nghttp2/**`, `config.h`, `Makefile`, or `tests/*.c`. Keep `src/*.c` and `include/h2_shared_policy.h` pure deterministic C11 library code (no debug stdio/fd output calls, file/process/socket syscalls, inline assembly, or `.init_array` constructors).
