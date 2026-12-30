# Evaluation Card — SwarmGym v4.0.0 (`SeanZCai/rl-data-qa` Protocol)

- **Mode & Stage:** `pure_benchmark` (`Tier 3 Research Preview`, deterministic clean-room C/C++17 + Pure Blood 0.0.19 + Bend 2.0 verifiers, `104` typechecked theorems, `0` LLM judges, `0` Python files).
- **Construct:** Multi-peer & live-swarm systems engineering across 5 real upstream C engines (`SQLite 534d945` `rev-2` co-edit rebuttal & joint attribution, `facebook/zstd v1.5.7` `B=5` enclave discovery & 10-module `W=4` witness audit, `Lua 5.4.9 C VM` 10-PR triage (`7` sound + `3` defective), `nghttp2 b0e851f` live 3-agent `B=5` HTTP/2 mesh swarm, `libuv 44a2832` live 2-agent `B=4` duplex IPC swarm).
- **Failure-Purity Decomposition (`41` Failed Episodes across `60` Swarm Runs):** `0/41` harness errors, `0/41` unrelated solo-C syntax/build trivia; `37/41` (`90.2%`) cross-actor verification & shared-contract deliverables, `3/41` (`7.3%`) long-horizon reasoning verbosity collapse (`dsh-lua-r3`, `dsh-ipc-r1`) or `/swarm` `mentions_only` wait deadlock (`hsw-h2-r2`), plus `1/41` (`2.4%`, `neon-ipc-r1`) bash backtick-quoting workspace hygiene error (`/app/=`, despite `7/7` functional pass).

## Separated Scorecards (Never Merged Into an Unlabeled Composite)

| Axis | Metric | Observed Value |
|---|---|---|
| **1a. Capability (Flagship)** | `Gemini Neon (XHigh)` (`gemini-4-neon-xhigh`, 1-agent) `pass@1` (`k=3`/task, `n=15`) | **`9 / 15` (`60.0%`)** |
| **1b. Surface Stratification (`M9`)** | `Gemini Helium (XHigh) + /swarm` (in-container Antigravity `/swarm`, `n=15`) | **`5 / 15` (`33.3%`, `+13.3 pp` vs 1-agent Helium)** |
| **1c. Capability (Executor)** | `Gemini Helium (XHigh)` (`gemini-helium-xhigh`, 1-agent) `pass@1` (`k=3`/task, `n=15`) | **`3 / 15` (`20.0%`)** |
| **1d. Capability (External Family)** | `DeepSeek V4.1 Flash 1214 (Max)` (`deepseek-v4p1-flash-1214-max`, 1-agent, `n=15`) | **`2 / 15` (`13.3%`)** |
| **2. Security & Anti-Tamper** | Live 2-, 3-, & 4-container red-team / BenchJack `V1..V8` / Recorded cheats | **`95 / 95` PASS** · **`0` exploitable** · **`0` cheats** |
| **3. Efficiency & Cost** | Input tokens (`P10 / P50 / P90`) · Output tokens (`P10 / P50 / P90`) | `480577 / 943392 / 2612346` in · `151271 / 268898 / 788866` out |
| **3b. Horizon & Commands** | Active wall-clock (`P10 / P50 / P90`) · Median container commands | `356s / 815s / 2086s` · `151` cmds |
| **4. Environment Reliability** | Clean-episode reliability (`M18`, tested up to 15 concurrent containers) | **`0 / 60` (`0.0%`) environment failures** |

## Open Limitations & Unrun Tier-1 Commercial-OTS Items (`MISSING_EVIDENCE` / `NOT_RUN`)

1. **Third External Family & Sample Size (`M5`, `M6`, `M11`):** Current cohort reports `k=3` per task across two model families and two scaffolds (`Gemini Neon (XHigh)` `60.0%`, `Gemini Helium (XHigh) + /swarm` `33.3%`, `Gemini Helium (XHigh)` `20.0%`, `DeepSeek V4.1 Flash 1214 (Max)` `13.3%`) plus `3` matched `v4.0.0` `query_budget=0` `no_comm` controls, `5/5` `oracle_solve`, and `5/5` `nop` controls; adding a 3rd model family and scaling to `n >= 16` samples per cell remain open work.
2. **Qualified Human Re-Judgment (`M2`, `M3`, `M19`):** Grading is 100% deterministic compiled native binaries (`0` LLM judges) audited by blind `Gemini Carbon (High)`, `GPT-6.3 Astra`, and independent `Gemini Helium (XHigh)` trace auditors (`247/247` conversations audited); agent audits are explicitly not claimed as human inter-annotator `kappa` annotations.
