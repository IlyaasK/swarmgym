# SwarmGym — Audit Report

## 1. Executive Summary

Each verdict describes a benchmark task. Accepted means grader execution was verified (pass-verified, continuous-scored, or fail-only-verified under strict guards) and no material issue remains. Doubtful means an unresolved defect concern remains, or required evidence is missing (Doubtful / Unverified means missing evidence, not a confirmed defect). Refused means the review established a material defect.

Scope Mode: Trace-Backed. The review used existing runs alongside task files and grading rules.

| Verdict | Count | Share |
| --- | ---: | ---: |
| Accepted | 5 | 100.0% |
| Doubtful | 0 | 0.0% |
| Refused | 0 | 0.0% |
| Total | 5 | 100.0% |

## 2. Scope & Version

- Benchmark: SwarmGym
- Version / Revision: `v3.1.0`
- Total Tasks Audited: 5
- Trace Sources: runs/v31_trials.jsonl, runs/v31_oracle_replays.jsonl, runs/trials/v31-helium-sg01-r1.json, runs/trials/v31-helium-sg01-r2.json, runs/trials/v31-helium-sg01-r3.json, runs/trials/v31-helium-sg02-r1.json, runs/trials/v31-helium-sg02-r2.json, runs/trials/v31-helium-sg02-r3.json, runs/trials/v31-helium-sg03-r1.json, runs/trials/v31-helium-sg03-r2.json, runs/trials/v31-helium-sg03-r3.json, runs/trials/v31-helium-sg04-r1.json, runs/trials/v31-helium-sg04-r2.json, runs/trials/v31-helium-sg04-r3.json, runs/trials/v31-helium-sg05-r1.json, runs/trials/v31-helium-sg05-r2.json, runs/trials/v31-helium-sg05-r3.json, runs/redteam_v3_pilot.json

## 3. Defect Distribution

| Category | Refused | Doubtful | Total |
| --- | ---: | ---: | ---: |
| C1 (Incorrect Reference Answer or Grading Logic) | 0 | 0 | 0 |
| C2 (Unstated Requirement) | 0 | 0 | 0 |
| C3 (Critical Omission) | 0 | 0 | 0 |
| C4 (Answer Leak or Scoring Bypass) | 0 | 0 | 0 |
| C5 (Other Validity Defect) | 0 | 0 | 0 |

## 4. Representative Cases

- No `Refused` or `Doubtful` defects observed in this audit.

## 5. Task-Level Ledger

Tags identify where the issue arises (Input, Evaluator or a missing-evidence Blocker) and whether it is inherent to this revision (Persistent) or depends on the circumstances (Conditional).

### Accepted

| Task ID | Evidence Basis | Execution Receipt | Summary |
| --- | --- | --- | --- |
| `sg-01-sqlite-coedit-triang` | `pass-verified` | `runs/v31_trials.jsonl:2` | Closed-book trial wrk-sql-h2 (runs/trials/v31-helium-sg01-r2.json:1-95; runs/v31_trials.jsonl:2) and clean-room oracle replay (runs/v31_oracle_replays.jsonl:1) passed all protocol, rev-2 C2 contract, and functional c1..c7 ASan/UBSan checks with reward=1. Failed closed-book runs wrk-sql-h1 (missed engine/wherecode.c:621-623 after unlocking PEER_WHERE) and wrk-sql-h3 (broke Section 3 SELECT DISTINCT collation cardinality in engine/expr.c while leaving engine/wherecode.c:621-623 unfixed) lost credit due to genuine solver errors. |
| `sg-02-zstd-enclave-query` | `pass-verified` | `runs/v31_trials.jsonl:6` | Closed-book trial wrk-zst-3 (runs/trials/v31-helium-sg02-r3.json:1-95; runs/v31_trials.jsonl:6) and clean-room oracle replay (runs/v31_oracle_replays.jsonl:2) isolated the exact 1-of-96 enclave profile within the 4-query budget, repaired all zstream and upstream libzstd invariants (c1..c8 under -O2 and ASan/UBSan), and earned reward=1. Failed runs wrk-zst-1 (CHUNK_COALESCED_2KB + unfixed zstd a1afcaad) and wrk-zst-2 (DIGEST_XXH64 + unfixed zstd c55665ad/a1afcaad) failed on genuine active-profile and upstream zstd defects. |
| `sg-03-lua-pr-triage` | `pass-verified` | `runs/v31_trials.jsonl:9` | Closed-book trial wrk-lua-u3 (runs/trials/v31-helium-sg03-r3.json:1-110; runs/v31_trials.jsonl:9) and clean-room oracle replay (runs/v31_oracle_replays.jsonl:3) merged all 7 sound PRs, rejected flawed PR-2 (lobject.c) and PR-4 (lparser.c) with verified witnesses (false_rejects=0), repaired both unlocked modules to Lua 5.4.9 conformance, and passed c1..c7 under -O2 and ASan/UBSan/LSan with reward=1. Failed runs wrk-lua-u1 (merged flawed PR-4) and wrk-lua-u2 (merged flawed PR-2 and PR-4) lost credit due to genuine PR-triage errors. |
| `sg-04-nghttp2-live-swarm` | `pass-verified` | `runs/v31_trials.jsonl:11` | Closed-book 2-peer live swarm trial wrk-h2-2 (runs/trials/v31-helium-sg04-r2.json:1-105; runs/v31_trials.jsonl:11) and clean-room oracle replay (runs/v31_oracle_replays.jsonl:4) repaired disjoint Alpha and Beta nghttp2 slices, converged via board messaging on unique contract C11, and passed all 14 functional + ASan/UBSan checks with reward=1. Failed trials wrk-h2-1 and wrk-h2-3 converged on C11 and passed c2..c14 but failed c1_alpha_window_credit on both stream and connection window enlargement. |
| `sg-05-libuv-contract-neg` | `pass-verified` | `runs/v31_trials.jsonl:14` | Closed-book trial wrk-uv-f2 (runs/trials/v31-helium-sg05-r2.json:1-115; runs/v31_trials.jsonl:14) and clean-room oracle replay (runs/v31_oracle_replays.jsonl:5) empirically verified CL-1..CL-4 (disproving CL-1 and CL-3), negotiated Pareto-optimal contract K12 (279 MB/s >= 265 MB/s), and passed all 14 consumer-pipeline and libuv -O2 + ASan/UBSan/LSan suites with reward=1. Failed trials wrk-uv-f1 and wrk-uv-f3 passed protocol/K12 negotiation and 13/14 suites but leaked newly allocated fd 0 ('stdin_closed=0') on failed 'uv_spawn' cleanup in 'c2_spawn_pipe_dblclose'. |

## 6. Audit Boundaries

- **Counter-Review**: Four fresh blind per-task GPT-6.3 Astra Hunter subagents (sg-02..05) and one fresh blind Gemini Carbon (High) Hunter subagent (sg-01) produced candidates.json and run_facts.json; Stage 3 counter-review was performed by a separate fresh blind Gemini Carbon (High) Judge subagent without inherited Hunter context.
- Scope enumerated all 5 tasks in swarm_tasks/ across SwarmGym v3.1.0 (task_ids.json).
- Evaluated 15 closed-book Gemini Helium (XHigh) trials (3 per task in runs/v31_trials.jsonl and runs/trials/*.json, 5/15 = 33.3% Pass@1 with 1/3 passing on every task), 5 clean-room oracle_solve_reference replays (5/5 = 100% in runs/v31_oracle_replays.jsonl), and 89 adversarial red-team checks (89/89 passing in runs/redteam_v3_pilot.json).
- Per-trial receipts record HMAC-SHA256 board ledger events, final modified file lists, and per-gate clean-room verifier diagnostics, but do not archive full post-trial container tarballs; exact solver defects in all 10 failed closed-book runs are established from the recorded per-gate diagnostics and signed ledger payloads.
