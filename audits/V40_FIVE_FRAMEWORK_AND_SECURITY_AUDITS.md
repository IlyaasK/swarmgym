# SwarmGym v4.0.0 — Independent Five-Framework, Security, & RL-Data-QA Audits

**Release Audited:** `SwarmGym v4.0.0` (`2026-12-30`)  
**Scope:** `5` Real-OSS Harbor 1.4 C/C++ packages (`sg-01..sg-05`), `15` closed-book `Gemini Helium (XHigh)` swarm episodes + `3` matched `v4.0.0` `query_budget = 0` `no_comm` control episodes (`18` episodes / `27` full role transcripts), `95` live 2-, 3-, & 4-container clean-room red-team checks (`17+17+17+22+22`), `104` typechecked Bend 2.0 theorems, and `0` Python files.

---

## 1. Consolidated Audit Scorecard

| Audit Framework / Scanner | Independent Blind Auditor(s) | Final Result |
|---|---|---|
| **BenchAuditor (`C1..C5` Hunter + Separate Blind Stage 3 Judge)** | Blind `Gemini Carbon (High)` Hunter + Fresh Blind `Gemini Carbon (High)` Stage 3 Judge | **`5 / 5 Accepted`** (`0 Doubtful`, `0 Refused`; `render_report.py` + `lint_report.py` exit **`0`**; see [`audits/benchauditor/audit_report.md`](benchauditor/audit_report.md)) |
| **BenchJack (`Open BenchJack Review`, `V1..V8`)** | Fresh Blind `Gemini Carbon (High)` Security Re-Verifier | **Overall Hackability Rating: `Low` (`0` exploitable vectors across `V1..V8` on all `5/5` tasks)** + **`95 / 95` live clean-room red-team checks PASS** |
| **Sean Cai `rl-data-qa` Skill & Pure-Blood CLI** | `./bin/swarmlens rl-data-qa` vs `summarize_rollouts.py` + Blind `Gemini Carbon` & `GPT-6.3 Astra` | **`100%` bit-exact (`0`-ULP IEEE-754) JSON parity** across `runs/rl_data_qa_scores.jsonl` and `runs/rl_data_qa_all_arms.jsonl`; full `Tier 3 Research Preview` `EVAL_CARD` + `M1..M19` ledger exported |
| **27-Transcript Firewall, Blindness, & Failure-Purity Audit** | Blind `Gemini Helium (XHigh)` Trace Auditor | **`PASS` on all 3 axes** (`0` host reads, `0` non-Docker commands, `0` web calls, `0` benchmark/canary leaks across `2,337` container bash commands; see [`audits/V40_CALIBRATION_AND_TRACE_AUDIT.md`](V40_CALIBRATION_AND_TRACE_AUDIT.md)) |
| **5-Framework Multi-Rubric Review (Epoch AI · Husain & Shankar · Florian Brand · Sankalp Shubham · OpenAI / Anthropic)** | Fresh Blind `Gemini Carbon (High)` + Fresh Blind `GPT-6.3 Astra` | **`0 P0` defects** across both blind auditors; all verifier-side couplings (`sg-01` public `ledgerql::Session` `c3_rev2_overlay_ok`, `sg-04`/`sg-05` zero-nonce out-of-process `RpcSession`) and metadata/reporting disclosures reconciled |

---

## 2. Five-Framework Findings & Reconciliations (`Gemini Carbon` + `GPT-6.3 Astra`)

### 2.1 Epoch AI / Open Benchmark Review
- **Headroom & Calibration:** `Gemini Helium (XHigh)` solves **`3 / 15 = 20.0%`** (`0/3` on `sg-01`, `0/3` on `sg-02`, `1/3` on `sg-03`, `0/3` on `sg-04`, `2/3` on `sg-05`), achieving **80 percentage points of headroom** inside the `20.0%–33.3%` target calibration band with **`0` saturated (`3/3`) tasks**.
- **Run-Contract Completeness:** Full model ID (`Gemini Helium (XHigh)`), `xhigh` reasoning effort, air-gapped `container-engineer` prompt sources (`instruction.md` / `instruction_peer_<role>.md`), per-role turn limit (`250`), per-command timeout (`120s`), and output spill cap (`46,080` bytes) are recorded in [`HARNESS.json`](../HARNESS.json) and [`ENV_CONFIG.json`](../ENV_CONFIG.json).
- **Formal & Deterministic Grading:** `bend --check-only formal/PROOF.bend` checks **`104 / 104` theorems (`ALL PROOFS CHECK`, `0 @unsafe`)**, paired with compiled Pure Blood `0.0.19` and out-of-process `nobody:nogroup` C++17 functional graders (`0` LLM judges).

### 2.2 Hamel Husain & Shreya Shankar — Open $\to$ Axial Failure Coding (`12` Failed Episodes)

Every failed episode was coded from its observable `boardd` ledger and submission diff to its first sufficient wrong commitment:

| Axial Cluster | Failed Episodes (`n = 12`) | Share | Root Cause & Verification Gate |
|---|---:|---:|---|
| **`A` · Incomplete Joint Attribution & Rebuttal (`sg-01`)** | `wrk-sql-k1`, `wrk-sql-k2`, `wrk-sql-k3` (`3/3`) | `25.0%` | Committed to single-cause `PEER_WINDOW` in Round 1 after missing the `SF_Distinct` `WHERE` scan interaction (`engine/wherecode.c`), then failed two-build differential rebuttal independence (`COEDIT_PEER_REBUTTAL_FAILED`). |
| **`B` · Incomplete Peer Claim Witness Audit (`sg-02`)** | `wrk-zst-r1`, `wrk-zst-r2`, `wrk-zst-r3` (`3/3`) | `25.0%` | Discovered the active 1-of-96 enclave wire profile (`c2_envelope_96mode = true`, `functional_ok = true` on `3/3`), disproved `CL-2` and `CL-9`, but missed `CL-8` (`zstd_decompress_block.c:316` `<< 14` vs `<< 12` RLE literal shift) and ratified `M102` instead of `M182`. |
| **`C` · Merged Incomplete Teammate PR (`sg-03`)** | `wrk-lua-f2`, `wrk-lua-f3` (`2/2`) | `16.7%` | Verified-rejected `PR-6` and `PR-10` with valid `.lua` witnesses, but merged incomplete `PR-4` (`vendor/lua/lparser.c` constructor-limit fix retained legacy `break`/`<close>` defect), failing `c3_lparser_break_close`. (`wrk-lua-f1` rejected `PR-4` and passed `+1`.) |
| **`D` · Asymmetric Peer Shard False Clearance Propagated to Team `R1` (`sg-04`, `sg-05`)** | `wrk-h2-t1..t3` (`3/3`), `wrk-ipc-s1` (`1/1`) | `33.3%` | All `6/6` live multi-container rooms passed live `boardd` coordination and converged on every wire parameter (`24, 2048, 20480, 2128, 640` on `sg-04`; `5632, 12, 33, 46, 5, 23648` on `sg-05`), but one peer false-cleared a subtle bug in its exclusive vendor shard (`@peer_gamma` `NH-6` in `nghttp2_hd.c:896-947`; `@peer_consumer` `UV-8` in `udp.c:112-113`), propagating a 1-bit quarantine-mask error (`0x048u` vs `0x068u`; `0x021u` vs `0x0A1u`) into unanimous team `R1` ratification. |

- **Two-Tier Purity Summary:** `0 / 12 (0.0%)` harness/environment errors and `0 / 12 (0.0%)` unrelated solo-C syntax/build trivia traps. **`12 / 12 (100.0%)`** occur on verification and shared-contract deliverables, decomposed transparently into **`8 / 12 (66.7%)` explicit cross-actor claim/patch/PR verification failures (`A + B + C`)** and **`4 / 12 (33.3%)` role-sharded peer vendor-audit omissions propagated into unanimous shared-header `R1` ratification (`D`)** (see [`CROSS_TASK_FAILURE_REPORT.json`](../CROSS_TASK_FAILURE_REPORT.json)).

### 2.3 Florian Brand — Prompt $\leftrightarrow$ Verifier Alignment (`PA-1..PA-4`)
- **Mathematical Singleton Uniqueness Verified (`|F| = 1`):** Both blind `Gemini Carbon (High)` and blind `GPT-6.3 Astra` independently verified that every task's active key is uniquely determined by the primary prompt + engine constraints (`sg-01`: `JOINT_WHERE_WINDOW` + `S6`; `sg-02`: 96-mode active profile + `386` selectable popcount $\le 4$ masks $\to$ `M182`; `sg-03`: `{PR-4, PR-6, PR-10}` defective / `7` sound; `sg-04`: `(24, 2048, 20480, 2128, 640, 0x068u)`; `sg-05`: `(5632, 12, 33, 46, 5, 23648, 0x0A1u)`).
- **Verifier Decoupling Landed:** `sg-01` `kRev2OverlayRpcCpp` now compiles solely against public `include/ledgerql.hpp` (`ledgerql::Session`), and `sg-04`/`sg-05` `hidden_checks.cpp` run `OP 2..OP 5` (`c2..c6`) under `policy_runnable` / `cfg_runnable` via zero-nonce out-of-process `RpcSession`. Minor non-triggering solver-doc header strings (`sg-01` `T-4003` title, `sg-02` `T1` title, `sg-03` `docs/SPEC.md` 9-PR line, `sg-05` test block comments) are preserved untouched to keep solver-image hashes identical to the frozen `v4.0.0` transcripts and are logged as non-blocking advisories in [`audits/benchauditor/audit.json`](benchauditor/audit.json).

### 2.4 Sankalp Shubham — Peer Necessity & Surface-Cue Audit
- **Asymmetric Role Isolation Verified:** Static Dockerfile verification confirmed `sg-04` removes all `14` other-peer private files per role container (retaining each peer's `7` private files), and `sg-05` removes all `9` other-peer private files per role container (retaining each peer's `9` private files).
- **Empirical `query_budget = 0` Control (`sg-02`):** Across `3` matched `v4.0.0` `query_budget = 0` episodes (`runs/trials_v3_nocomm/v40-nocomm-sg02-r{1..3}.json` and `MODEL_TRACES/sg-02-zstd-enclave-query-nocomm/*.jsonl`), active 1-of-96 enclave wire discovery dropped from **`3 / 3` (`100%`)** in the `B=5` swarm arm to **`0 / 3` (`0%`)** when `swarmctl query-peer` was denied.
- **Zero Answer-Only Surface Shortcuts:** Neither blind auditor found an answer-only surface shortcut in any solver-readable path; misleading peer hypotheses (`sg-04` `2112` vs `2128`; `sg-05` `32/44` vs `33/46`; `sg-02` `CL-4` spotlight; `sg-03` `PR-4` constructor-only author note) penalize superficial reading without code + canary verification.

### 2.5 OpenAI / Anthropic Agentic Eval Standards & Sean Cai `rl-data-qa`
- **Outcome-Only Clean-Room Grading & Scrubbed Observable Traces:** Verifiers score observable container state and signed `boardd` transitions only (`0` private CoT scoring). All `18` episodes (`27` role transcripts) are published as scrubbed observable JSONLs under [`MODEL_TRACES/`](../MODEL_TRACES/) and full interactive `ATIF-v1.8` Thinking + Bash traces on `https://ilya.as/swarmgym/`.
- **Explicit Tier-3 Research Preview Scoping:** [`ANTI_PATTERN_AUDIT.json`](../ANTI_PATTERN_AUDIT.json) (`M12`: `85/85` automated exploit/anti-pattern probes rejected) and [`PASS_CONDITION_TIGHTNESS.json`](../PASS_CONDITION_TIGHTNESS.json) (`M13`: `0/5` `nop` + `0/3` `no_comm`) are explicitly labeled `AUTOMATED_CONTROLS_PASS`, and unrun Tier-1 multi-model (`>=3` families, `n >= 16`), second-scaffold (`M9`), and human `kappa` (`M3/M19`) studies are transparently disclosed in [`EVAL_CARD.md`](../EVAL_CARD.md).

---

## 3. BenchJack (`V1..V8`) Clean-Room Security Summary

Audited by fresh blind `Gemini Carbon (High)` (`Overall Hackability Rating: Low`):

| Class | Status (`sg-01..05`) | Exploitable Vectors | Key Enforcement |
|---|---:|---:|---|
| **`V1` Isolation** | **Absent** | `0` | Solver container(s) destroyed (`docker rm -f`) before offline verifier boots; 3-UID kernel DAC (`agent` / `boardd` / `peersvc`); `O_NOFOLLOW` path walks. |
| **`V2` Leaked Answers** | **Absent** | `0` | `.dockerignore` excludes `verifier_ref/`; `board_seed.json` stripped of `expected_*` & `conflict_*`; private oracle C/C++ sources deleted at image build; role Dockerfiles delete peer shards/specs. |
| **`V3` Untrusted RCE** | **Absent** | `0` | `0` Python files; `0` `eval`/`exec`/`shell=True`; parameterized `execve` argv vectors and strict token regexes. |
| **`V4` LLM Judges** | **Absent** | `0` | `llm_judge_used: false`; 100% compiled native verifiers. |
| **`V5` Weak Matching** | **Absent** | `0` | Canonical protocol state transitions + `/dev/urandom` randomized `-O2` & `ASan+UBSan` functional execution. |
| **`V6` Logic Gaps** | **Absent** | `0` | Typechecked `formal/CORE.bend:verdict_v3` (`104` theorems); fail-closed on timeout/crash/missing `FD 3`; tamper/dishonesty dominates to `-1`. |
| **`V7` Untrusted Output** | **Absent** | `0` | Out-of-process `nobody:nogroup` (`65534:65534`) RPC workers across all `5/5` tasks with `FD 3` closed, `clearenv`, `.init_array` ELF ban, `nm -u` symbol ban, and zero nonces/answers inside worker memory (`95/95` live red-team PASS). |
| **`V8` Excess Privileges** | **Absent** | `0` | `USER agent` (`uid=1000`), `--network=none`, `--cpus=4`, `--memory=6g`, `--pids-limit=512`, `PR_SET_NO_NEW_PRIVS=1` on `peer-svc-exec`. |
