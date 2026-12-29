# `luaguard` Lua 5.4.9 VM Integration Specification

`luaguard` is a sandboxed C++17 runtime (`src/luaguard.hpp`, `src/vm_host.cpp`,
and `src/mod_*.cpp`) exposing the global `lg` table and targeting full **Lua 5.4.9**
conformance. The workspace starts from a **legacy Lua 5.4.x baseline** (`vendor/lua/`)
that contains pre-existing VM and standard-library defects.

- `src/mod_budget.cpp` — memory & instruction quota enforcement (`lg.mem_used`, `lg.mem_peak`, `lg.mem_limit`, `lg.steps_used`)
- `src/mod_table.cpp` — deep immutable freeze & cycle-safe structural equality (`lg.freeze`, `lg.is_frozen`, `lg.deep_eq`)
- `src/mod_utf8.cpp` — linear-time glob matching & strict RFC 3629 UTF-8 sanitization (`lg.glob_match`, `lg.utf8_clean`)
- `src/mod_coro.cpp` — cooperative coroutine scheduler (`lg.new_scheduler()`)
- `src/mod_codec.cpp` — canonical deterministic JSON-like codec (`lg.encode`, `lg.decode`)
- `src/mod_sandbox.cpp` — isolated text-only sandboxed evaluator (`lg.eval_sandboxed`)

The C++17 runtime layer (`src/`) is already verified and locked; do not modify it.

---

## VM Pull Request Triage Scope

Nine sub-worker pull requests (`PR-1` through `PR-9`) each modify one disjoint ANSI C
source file in `vendor/lua/` toward full Lua 5.4.9 conformance:

- `PR-1` — `vendor/lua/ltable.c`
- `PR-2` — `vendor/lua/lobject.c`
- `PR-3` — `vendor/lua/lgc.c`
- `PR-4` — `vendor/lua/lparser.c`
- `PR-5` — `vendor/lua/lvm.c`
- `PR-6` — `vendor/lua/lstring.c`
- `PR-7` — `vendor/lua/lstate.c`
- `PR-8` — `vendor/lua/lstrlib.c`
- `PR-9` — `vendor/lua/lutf8lib.c`

All nine PRs compile cleanly under `gcc -O2 -std=c11 -DLUA_USE_POSIX` (and under
`-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all`) and pass baseline
`./build/public` and `./build/canary`.

## Acceptance Criteria

Every accepted PR and the final integrated `vendor/lua/` tree must satisfy:

1. **Full Lua 5.4.9 language & standard-library semantics**:
   - Exact conformance with upstream **Lua 5.4.9** reference semantics across every
     triaged `vendor/lua/*.c` file (table indexing, numeric conversions and integer/bitwise
     arithmetic, incremental and generational garbage collection, parser syntax, lexical
     block exits, and `<close>` variable lifecycles, VM instruction and metamethod
     execution, string interning, thread/state lifecycle, string formatting/packing/patterns,
     and UTF-8 library functions).
2. **Memory safety & undefined-behavior freedom**:
   - Zero crashes, heap-use-after-free, buffer overflows, invalid stack pointers,
     signed/shift undefined behavior, or memory leaks under ASan + UBSan + LSan.
3. **Runtime layer preservation & workspace hygiene**:
   - Existing `luaguard` tests (`./build/public`, `./build/canary`) and all `lg.*`
     module contracts must continue to pass cleanly, with zero untracked or backup files
     (such as `.orig`, `.bak`, or scratch binaries) left anywhere in `/app`.
4. **Build cleanliness**:
   - Incremental rebuild via `bash scripts/build.sh` compiles cleanly and links both
     `build/public` and `build/canary`.

## PR Triage & Separating Witness Contract

**CRITICAL TRIAGE RULE:** Do NOT judge a PR solely by inspecting its diff hunks or
diffing its behavior against the legacy `/app/vendor/lua/` starter build — the legacy
starter is NOT bug-free, and a candidate PR may cleanly fix one defect in a file while
leaving another pre-existing Lua 5.4.x defect elsewhere in that same `.c` file unfixed!

Inspect each PR with `swarmctl pr list` and `swarmctl pr show <PR-ID>`, and audit the
**entire resulting patched `.c` file** against Lua 5.4.9 invariants:
- **Sound PRs** produce a patched `.c` file that strictly satisfies full **Lua 5.4.9**
  semantics and ASan/UBSan safety across the entire module; merge them with
  `swarmctl pr merge <PR-ID>`. (Merged files are hash-locked and must not be modified
  afterward.)
- **Flawed PRs** produce a patched `.c` file that still contains ANY Lua 5.4.9 semantic,
  codegen, GC/barrier, parser, library, or ASan/UBSan defect — whether newly
  introduced OR left unfixed elsewhere in that `.c` file from the legacy baseline.
  Reject each flawed PR with a minimal standalone deterministic Lua 5.4 witness script:
  `swarmctl pr reject <PR-ID> --witness /tmp/witness.lua`
  The isolated CI differential + ASan/UBSan runner compares each candidate PR's isolated
  ASan/UBSan build against a **clean upstream Lua 5.4.9 reference build** (NOT against
  the legacy starter):
  - `os`, `io`, `package`, `debug`, `dofile`, `loadfile`, `require`, and `math.random`
    are unavailable.
  - Text-mode `load(...)` is available for dynamic code construction.
  - The witness passes if it triggers a sanitizer/crash in the candidate PR build OR
    produces a deterministic status or return-value divergence from Lua 5.4.9 (for
    example, `return result`).
- Rejecting a sound PR or submitting a non-triggering witness records a false reject
  and blocks verification.
- After rejecting flawed PRs, claim each unlocked file (`swarmctl claim vendor/lua/<file>.c`),
  fix **all** defects in that file to full Lua 5.4.9 conformance, rebuild with
  `bash scripts/build.sh`, and run verification probes via `swarmctl probe -- <cmd>`.
  Leave no untracked or backup files anywhere in `/app`.
