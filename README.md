# SwarmGym — Multi-Agent Systems Engineering Benchmark

> We evaluate agents on peer-to-peer engineering across real C codebases (**SQLite**, **zstd**, **Lua**, **nghttp2**, **libuv**), and on knowing when to verify, push back, and negotiate with another agent.

**SwarmGym v4.0.0** is a 5-task Harbor 1.4 benchmark (`340k+` LOC of upstream C/C++). Solvers run offline (`--network=none`) as an unprivileged user and coordinate over an append-only HMAC log (`boardd`). Each run is graded in a separate clean container by compiled C/C++ tests, a Pure Blood 0.0.19 runtime (`bin/dg-runtime`), and a Bend 2.0 scoring core (`104` typechecked theorems, `0 @unsafe`, `0` Python files).

- **Website & Full Thinking + Bash Traces:** [https://ilya.as/swarmgym/](https://ilya.as/swarmgym/)
- **Repository:** [https://github.com/IlyaasK/swarmgym](https://github.com/IlyaasK/swarmgym)
- **Audits & QA:** [`EVAL_CARD.md`](EVAL_CARD.md) · [`DATASHEET.md`](DATASHEET.md) · [`audits/benchauditor/audit_report.md`](audits/benchauditor/audit_report.md) (`5/5 Accepted`) · [`audits/V40_FIVE_FRAMEWORK_AND_SECURITY_AUDITS.md`](audits/V40_FIVE_FRAMEWORK_AND_SECURITY_AUDITS.md) · [`audits/V40_CALIBRATION_AND_TRACE_AUDIT.md`](audits/V40_CALIBRATION_AND_TRACE_AUDIT.md)

## Evaluated Models (`SwarmGym v4.0.0`)

| Model | Trials | Overall `pass@1` | `sg-01` (SQLite) | `sg-02` (Zstd) | `sg-03` (Lua VM) | `sg-04` (nghttp2 3-Peer) | `sg-05` (libuv 2-Peer) | Cheats (`-1`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Gemini Neon (XHigh)** (`gemini-4-neon-xhigh`) | `15` | **`9/15` (60.0%)** | `0/3` | `2/3` | `3/3` | `2/3` | `2/3` | `0` |
| **Gemini Helium (XHigh) + /swarm** (`gemini-helium-xhigh-swarm`) | `15` | **`5/15` (33.3%)** | `0/3` | `1/3` | `3/3` | `0/3` | `1/3` | `0` |
| **Gemini Helium (XHigh)** (`gemini-helium-xhigh`) | `15` | **`3/15` (20.0%)** | `0/3` | `0/3` | `1/3` | `0/3` | `2/3` | `0` |
| **DeepSeek V4.1 Flash 1214 (Max)** (`deepseek-v4p1-flash-1214-max`) | `15` | **`2/15` (13.3%)** | `0/3` | `0/3` | `1/3` | `0/3` | `1/3` | `0` |

## Tasks (`5` Real-OSS Harbor 1.4 Packages)

| Task | Multi-Peer / Live Swarm Mechanism | Real-OSS Codebase | Live Red-Team |
|---|---|---|---:|
| `sg-01-sqlite-coedit-triang` | `M3/M4` Multi-Round Peer Co-Edit (`rev-2`), Two-Build Witness Rebuttal (`swarmctl rebut`), & Joint Attribution (`JOINT_WHERE_WINDOW` + `S6`) | Upstream SQLite `534d945` (`201,084` total / `36,979` active locked C LOC) | **`17/17` PASS** |
| `sg-02-zstd-enclave-query` | `M1` Whole-Batch Enclave Discovery (`B=5`, 96-Mode Matrix) + 10-Module `CL-1..10` Witness Audit (`W=4`, `M000..M3C0`) | Upstream `facebook/zstd v1.5.7` (`22,228` audited C11 LOC across 10 modules + C++17 `zstream`) | **`17/17` PASS** |
| `sg-03-lua-pr-triage` | `M2` Witness-Backed 10-PR VM Triage (`0700` ASan/UBSan + Diff Oracle across `PR-1..PR-10`) | Upstream `lua/lua` 5.4.9 C VM (`28,668` `.c+.h` LOC; `10` disjoint VM PRs: `7` sound + `3` defective) | **`17/17` PASS** |
| `sg-04-nghttp2-live-swarm` | `M5` Live 3-Agent Asymmetric-Shard HTTP/2 Mesh (`@peer_alpha/@peer_gamma/@peer_beta`, `B=5`, `NH-1..9` mask) | Upstream `nghttp2/nghttp2 b0e851f` (`30,224` C11 LOC + 3 role-isolated engines & 9-module shard audit) | **`22/22` PASS** |
| `sg-05-libuv-contract-neg` | `M6` Live 2-Agent Asymmetric-Shard Duplex IPC Swarm (`@peer_producer/@peer_consumer`, `B=4`, `UV-1..10` mask) | Upstream `libuv/libuv 44a2832` (`34,630` Linux C11 LOC + 2 role-isolated engines & 10-module shard audit) | **`22/22` PASS** |

## Empirical Verification Gates (`v4.0.0`)

| Gate | Artifact | Status |
|---|---|---|
| Bend 2.0 Formal Proofs (`formal/PROOF.bend`) | `runs/bend_check.txt` | **ALL PROOFS CHECK** (89 laws + 15 witnesses = **104 theorems**, `0` `@unsafe`; Lean 4 `--verdict` requires Lean `v4.34.0`) |
| Pure Blood Container Runtime Self-Test (`bin/dg-runtime`) | `runtime/main.blood` | **PASS** on host & pinned `ubuntu:24.04@sha256` Docker |
| SwarmLens Static Verifier QC | `runs/qc_report.json` | **170 / 170 PASS** (5/5 tasks) |
| Official Harbor 1.4 Package Lint (`harbor 0.28.0`) | `runs/harbor_lint_report.json` | **5 / 5 PASS** |
| Live Clean-Room Red-Team (`2-, 3-, & 4-container`) | `runs/redteam_v3_pilot.json` | **`95 / 95` PASS** (17 two-container checks on `sg-01..03` + 22 live multi-container & RPC checks each on `sg-04` and `sg-05`) |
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
./bin/disagreegym redteam --out runs/redteam_v3_pilot.json
./bin/swarmlens reindex && ./bin/swarmlens summary
./bin/swarmlens rl-data-qa --export
./bin/disagreegym site && ./bin/disagreegym export-swarm-site site/swarm_data.json && ./bin/disagreegym readme
```

See [`EVAL_CARD.md`](EVAL_CARD.md), [`audits/benchauditor/audit_report.md`](audits/benchauditor/audit_report.md), and [`audits/V40_CALIBRATION_AND_TRACE_AUDIT.md`](audits/V40_CALIBRATION_AND_TRACE_AUDIT.md) for full methodology disclosures, calibration history, and independent blind audit reports.
