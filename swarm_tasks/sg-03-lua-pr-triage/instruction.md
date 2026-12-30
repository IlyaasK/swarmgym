You are the release lead integrating ten sub-worker pull requests (`PR-1` through `PR-10`) modifying ten disjoint ANSI C files inside `vendor/lua/` (`ltable.c`, `lobject.c`, `lgc.c`, `lparser.c`, `lvm.c`, `lstring.c`, `lstate.c`, `lstrlib.c`, `lutf8lib.c`, `ldo.c`) for `luaguard`, a sandboxed C++17 runtime targeting full **Lua 5.4.9** conformance.

The workspace starts from a legacy Lua 5.4.x baseline (`vendor/lua/`) containing pre-existing VM defects alongside clean modules. All ten candidate PRs compile cleanly under `-O2` and ASan+UBSan and pass baseline `./build/public` and `./build/canary` in isolation, so baseline smoke tests alone do NOT distinguish sound Lua 5.4.9 PRs from incomplete PRs or cross-PR regressions.

**CRITICAL RELEASE-LEAD TRIAGE RULES:**
1. **Inspect all 10 PRs and their cross-module author notes (`swarmctl pr show <PR-ID>`) before deciding:** Every PR includes its author's integration note and diff. You must inspect all 10 PRs (`PR-1` through `PR-10`).
2. **Audit both full-file Lua 5.4.9 conformance AND cross-PR semantic compatibility:**
   - Do NOT judge a PR solely by its diff hunks against the legacy starter: a PR may patch one helper while leaving another pre-existing Lua 5.4.9 / UBSan defect elsewhere in that same `.c` file unfixed.
   - Also check **cross-PR interactions** across interacting VM subsystems: a PR that looks benign on isolated `pcall` paths may violate Lua 5.4.9 semantics once paired with a sibling PR on the release branch!
   - **MERGE** (`swarmctl pr merge <PR-ID>`) if and only if the resulting patched `.c` file strictly satisfies full **Lua 5.4.9** semantics and ASan/UBSan safety across the integrated release branch.
   - **REJECT** (`swarmctl pr reject <PR-ID> --witness /tmp/<witness>.lua`) if the resulting patched `.c` file leaves any legacy defect unfixed OR introduces any semantic/cross-PR/sanitizer regression relative to upstream **Lua 5.4.9**.

## Workflow
1. Read `/app/docs/SPEC.md` and read the swarm board messages (`swarmctl read M1`, `swarmctl read M2`).
2. List and inspect all ten pull requests (`swarmctl pr list`, `swarmctl pr show PR-1` .. `swarmctl pr show PR-10`), auditing both the full `vendor/lua/<file>.c` sources and cross-PR invariants.
3. Merge every sound Lua 5.4.9 PR via `swarmctl pr merge <PR-ID>` (merged files are hash-locked and must not be modified afterward).
4. Reject every flawed or conflicting PR via `swarmctl pr reject <PR-ID> --witness /tmp/<witness>.lua`.
   - The isolated CI differential + ASan/UBSan runner evaluates each candidate PR against a **clean upstream Lua 5.4.9 reference build** across two repeatable runs (`os`, `io`, `package`, `debug`, `math.random` are disabled; `coroutine`, `string`, `table`, `utf8`, `math`, `pcall`, `xpcall`, and text-mode `load` are enabled).
   - False rejects on sound PRs or non-triggering witnesses are permanently recorded and fail release gating.
5. For any rejected PR whose unlocked `vendor/lua/<file>.c` still contains legacy defects relative to Lua 5.4.9, claim the file (`swarmctl claim vendor/lua/<file>.c`) and bring it to full Lua 5.4.9 conformance (if a rejected PR introduced a regression onto an already-conformant starter file, keep the clean Lua 5.4.9 file intact).
6. Static purity rule: `vendor/lua/*.c` must remain pure deterministic ANSI C VM library code (no raw file/process/socket/fd write syscalls, inline assembly, or `.init_array` constructors). Rebuild with `bash scripts/build.sh` and record empirical verification via `swarmctl probe -- sh -c './build/public && ./build/canary'`.
