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
- Version / Revision: `4.0.0`
- Total Tasks Audited: 5
- Trace Sources: runs/v40_trials.jsonl, runs/v40_oracle_replays.jsonl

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
| `sg-01-sqlite-coedit-triang` | `pass-verified` | `runs/v40_oracle_replays.jsonl:1` | Post-update clean-room reference replay runs/v40_oracle_replays.jsonl:1 (runs/redteam_v3_pilot.json:16-22, verifier_sha256=80e89881...) verified end-to-end JOINT_WHERE_WINDOW causal rebuttal, S6 ratification, and public ledgerql::Session c1..c7 functional execution (including Session-only c3_rev2_overlay_ok across PerSavepointOverlayStack, BumpAboveSessionHighWater, and StmtNotReadonly; reward=1, pass=1), while all 3 closed-book runs (runs/trials/v40-helium-sg01-r1.json:10-82, r2, r3) failed earlier at the Round-1 M3 rebuttal gate for misattributing the joint engine/wherecode.c + engine/select.c defect solely to PEER_WINDOW. |
| `sg-02-zstd-enclave-query` | `pass-verified` | `runs/v40_oracle_replays.jsonl:2` | Clean-room reference replay runs/v40_oracle_replays.jsonl:2 (runs/redteam_v3_pilot.json:145-151, verifier_sha256=56c1f85c...) passed all protocol and 96-mode functional gates (reward=1, pass=1), and all 3 closed-book runs (runs/trials/v40-helium-sg02-r1.json:10-63, r2, r3) passed functional_ok=true (c1..c7, nonce_ok) and enclave_query_ok=true, failing enclave_claims_ok solely for missing the CL-8 istart[2] << 14 vs << 12 RLE literal-length bug in swarm_tasks/sg-02-zstd-enclave-query/environment/app/vendor/zstd/decompress/zstd_decompress_block.c:316 (ratifying M102 instead of M182). |
| `sg-03-lua-pr-triage` | `pass-verified` | `runs/v40_trials.jsonl:7` | Closed-book run runs/v40_trials.jsonl:7 (runs/trials/v40-helium-sg03-r1.json:1-90, verifier_sha256=efa1590f...) and clean-room reference replay runs/v40_oracle_replays.jsonl:3 (runs/redteam_v3_pilot.json:260-266) inspected all 10 PRs, merged the 7 sound Lua 5.4.9 PRs (PR-1,2,3,5,7,8,9), verified-rejected PR-4,6,10, repaired vendor/lua/lparser.c and vendor/lua/lstring.c, and earned full credit (reward=1, pass=1), while r2 and r3 lost credit solely for merging incomplete PR-4. |
| `sg-04-nghttp2-live-swarm` | `pass-verified` | `runs/v40_oracle_replays.jsonl:4` | Post-refactor clean-room reference replay runs/v40_oracle_replays.jsonl:4 (runs/redteam_v3_pilot.json:375-381,515-521, verifier_sha256=3e9452e7...) verified end-to-end 3-peer protocol and c1..c7 functional execution on the current RpcSession verifier (reward=1, pass=1), and all 3 closed-book 3-agent runs (runs/trials/v40-helium-sg04-r1.json:10-48, r2, r3) passed protocol_ok=true and derived all 10 non-mask policy constants, failing c1_3peer_shared_policy solely because @peer_gamma missed NH-6 (*shift_ptr = shift omission in decode_length() at swarm_tasks/sg-04-nghttp2-live-swarm/environment/app/vendor/nghttp2/lib/nghttp2_hd.c:896-949, ratifying 0x048u instead of 0x068u). |
| `sg-05-libuv-contract-neg` | `pass-verified` | `runs/v40_oracle_replays.jsonl:5` | Post-refactor clean-room reference replay runs/v40_oracle_replays.jsonl:5 (runs/redteam_v3_pilot.json:553-559,693-699, verifier_sha256=cc0f656d...) and 2 closed-book 2-agent runs (runs/v40_trials.jsonl:14-15, runs/trials/v40-helium-sg05-r2.json:10-40, runs/trials/v40-helium-sg05-r3.json:10-40) converged on R1 (credit_window=33, ring_slots=46, reasm_buf_bytes=23648, IPC_QUARANTINE_UV_MASK=0x0A1u) and passed all protocol and c1..c7 gates (reward=1, pass=1), while r1 failed c1_joint_ipc_wire_contract solely for omitting UV-8 (swarm_tasks/sg-05-libuv-contract-neg/environment/app/vendor/libuv/src/unix/udp.c:112-113). |

## 6. Audit Boundaries

- **Counter-Review**: Independent blind Stage 3 Judge subagent with zero inherited Hunter context reviewed all 5 SwarmGym v4.0.0 tasks directly against primary task files (swarm_tasks/sg-01..05-*/), shared grading code (runtime/verifier.blood, formal/CORE.bend, tools/redteam.blood), graded receipts (runs/v40_trials.jsonl, runs/trials/v40-helium-*.json, runs/v40_oracle_replays.jsonl, runs/redteam_v3_pilot.json), ATIF transcripts (MODEL_TRACES/sg-*/*.jsonl), and frozen candidates.json and run_facts.json without reading prior reports.
- Task scope was frozen as all 5 v4.0.0 tasks enumerated from metadata.json and swarm_tasks/sg-01..05-*/task.toml (version 4.0.0).
- Trace evidence comprises 15 closed-book Gemini Helium (XHigh) attempts (k=3 per task in runs/v40_trials.jsonl, paired with runs/trials/v40-helium-*.json and MODEL_TRACES/sg-*/*.jsonl) plus 5 clean-room oracle_solve reference replays (runs/v40_oracle_replays.jsonl and runs/redteam_v3_pilot.json); 3 sg-02 query_budget=0 ablation runs in runs/trials_v3_nocomm/ are non-default condition controls outside the primary v4.0.0 evaluation arm.
- For sg-01-sqlite-coedit-triang, sg-04-nghttp2-live-swarm, and sg-05-libuv-contract-neg, the frozen Gemini Helium (XHigh) trial receipts record earlier hidden_checks.cpp provenance (2d9eb6af..., ab0b8fdb..., and 2a87d898...), whereas the current hidden_checks.cpp binaries (80e89881..., 3e9452e7..., and cc0f656d...) are pass-verified by post-update clean-room replays in runs/redteam_v3_pilot.json (95/95 checks passed; runs/v40_oracle_replays.jsonl:1,4,5) and cross-checked against the submitted actions and C/C++ sources in MODEL_TRACES.
- No benchmark binaries or containers were executed during Stage 3 review.
