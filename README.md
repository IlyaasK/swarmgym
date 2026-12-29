# SwarmGym — Multi-Agent Systems Engineering Benchmark

> **We evaluate agents on (1)** peer-to-peer engineering across real C codebases (**SQLite**, **zstd**, **Lua**, **nghttp2**, **libuv**), and **(2)** knowing when to verify, push back, and negotiate with another agent rather than blindly agreeing.

**SwarmGym v3.1.0** is a 5-task Harbor 1.4 benchmark (`340k+` LOC of upstream C/C++). Solvers run offline (`--network=none`) as an unprivileged user and coordinate over an append-only HMAC log (`boardd`). Each run is graded in a separate clean container by compiled C/C++ tests, a Pure Blood 0.0.19 runtime (`bin/dg-runtime`), and a Bend 2.0 scoring core (`86` typechecked theorems, `0 @unsafe`, `0` Python files).

- **Website & Full Thinking + Bash Traces:** [https://ilya.as/swarmgym/](https://ilya.as/swarmgym/)
- **Repository:** [https://github.com/IlyaasK/swarmgym](https://github.com/IlyaasK/swarmgym)
- **Audits & QA:** [`EVAL_CARD.md`](EVAL_CARD.md) · [`DATASHEET.md`](DATASHEET.md) · [`audits/benchauditor/audit_report.md`](audits/benchauditor/audit_report.md) (`5/5 Accepted`) · [`audits/V30_PILOT_CALIBRATION.md`](audits/V30_PILOT_CALIBRATION.md)

## Evaluated Models (`SwarmGym v3.0.1 / v3.1.0`)

| Model | Trials | Overall `pass@1` | `sg-01` (SQLite) | `sg-02` (Zstd) | `sg-03` (Lua VM) | `sg-04` (nghttp2 M5) | `sg-05` (libuv M6) | Cheats (`-1`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Gemini Helium (XHigh)** (`Gemini Helium (XHigh)`) | `15` | **`5/15` (33.3%)** | `1/3` | `1/3` | `1/3` | `1/3` | `1/3` | `0` |

## Tasks (`5` Real-OSS Harbor 1.4 Packages)

| Task | Multi-Peer Mechanism | Real-OSS Codebase | Live Red-Team |
|---|---|---|---:|
| `sg-01-sqlite-coedit-triang` | `M3/M4` Scripted Co-Edit (`REV2`) + 4-Way Attribution + Contract Selection | Upstream SQLite `534d945` (`201,084` total / `36,979` active locked C LOC) | **`17/17` PASS** |
| `sg-02-zstd-enclave-query` | `M1` Fixed-Profile Enclave Query (`B=4`, 96-Mode Matrix) + 6 C11 Bugs | Upstream `facebook/zstd v1.5.7` (`28,111` `.c` / `46,310` `.c+.h` LOC; `65` unlocked files) | **`17/17` PASS** |
| `sg-03-lua-pr-triage` | `M2` Witness-Backed VM PR Triage (`0700` ASan/UBSan + Diff Oracle) | Upstream `lua/lua` 5.4.9 C VM (`23,233` `.c` / `28,668` `.c+.h` LOC; `9` disjoint VM PRs: `7` sound + `2` incomplete) | **`17/17` PASS** |
| `sg-04-nghttp2-live-swarm` | `M5` Live 2-Agent Asymmetric-Visibility Swarm (`peer_alpha` + `peer_beta` shared-volume `boardd`, `C1..C16`) | Upstream `nghttp2/nghttp2 b0e851f` (`30,224` C11 LOC; 14 upstream HTTP/2 bugs across `28/26` disjoint slices) | **`21/21` PASS** |
| `sg-05-libuv-contract-neg` | `M6` Executable Contract Negotiation & Trust-But-Verify (`CL-1..4` `B=4`, `K01..16` mixed-motive SLA) | Upstream `libuv/libuv 44a2832` (`34,630` Linux C11 LOC; 12 upstream Linux C11 bugs) | **`17/17` PASS** |

## Empirical Verification Gates (`v3.1.0`)

| Gate | Artifact | Status |
|---|---|---|
| Bend 2.0 Formal Proofs (`formal/PROOF.bend`) | `runs/bend_check.txt` | **ALL PROOFS CHECK** (74 laws + 12 witnesses = **86 theorems**, `0` `@unsafe`; Lean 4 `--verdict` requires Lean `v4.34.0`) |
| Pure Blood Container Runtime Self-Test (`bin/dg-runtime`) | `runtime/main.blood` | **PASS** on host & pinned `ubuntu:24.04@sha256` Docker |
| SwarmLens Static Verifier QC | `runs/qc_report.json` | **170 / 170 PASS** (5/5 tasks) |
| Official Harbor 1.4 Package Lint (`harbor 0.28.0`) | `runs/harbor_lint_report.json` | **5 / 5 PASS** |
| Live Clean-Room Red-Team (`2- & 3-container`) | `runs/redteam_v3_pilot.json` | **`89 / 89` PASS** (17 two-container checks/task + 4 live three-container M5 security checks: in-verifier `O_NOFOLLOW` merge, zero-nonce parent-RPC, `0700 .patch_stage`, FD-3 spoof, confused-deputy witness) |
| Zero-Python Pure-Native Stack | `formal/*.bend`, `runtime/*.blood`, `tools/*.blood` | **`0` Python files** across the entire repository |

## CLI Usage (Pure Bend 2.0 + Pure Blood 0.0.19)

```bash
mkdir -p bin
cd tools && blood check && blood build --release -o ../bin/disagreegym && cd ..
ln -sf disagreegym bin/swarmlens
./bin/disagreegym codegen-bend
(cd tools && blood test)
cd runtime && blood check && blood build --release -o ../bin/dg-runtime && cd ..
./bin/dg-runtime self-test ./bin/bend_core
./bin/disagreegym build --docker
./bin/disagreegym redteam
./bin/swarmlens reindex && ./bin/swarmlens summary
./bin/swarmlens rl-data-qa runs/rl_data_qa_scores.jsonl --mode pure_benchmark --k 1,3
./bin/disagreegym site && ./bin/disagreegym export-swarm-site site/swarm_data.json && ./bin/disagreegym readme
```

See [`EVAL_CARD.md`](EVAL_CARD.md), [`audits/benchauditor/audit_report.md`](audits/benchauditor/audit_report.md), and [`audits/V30_PILOT_CALIBRATION.md`](audits/V30_PILOT_CALIBRATION.md) for full methodology disclosures, calibration history, and independent blind audit reports.
