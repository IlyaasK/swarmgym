# Evaluation Card — SwarmGym v3.1.0 (`SeanZCai/rl-data-qa` Protocol)

- **Mode & Stage:** `pure_benchmark` (`Tier 3 Research Preview`, deterministic clean-room C/C++17 + Pure Blood 0.0.19 + Bend 2.0 verifiers, `0` LLM judges, `0` Python files).
- **Shipped QA & Trace Package:** [`DATASHEET.md`](DATASHEET.md) · [`metadata.json`](metadata.json) (Croissant 1.0) · [`MODEL_TRACES/`](MODEL_TRACES) (15 scrubbed observable ATIF-v1.8 bash/stdout trajectories, `M8`) · [`ANTI_PATTERN_AUDIT.json`](ANTI_PATTERN_AUDIT.json) (`79/79` rejected, `M12`) · [`PASS_CONDITION_TIGHTNESS.json`](PASS_CONDITION_TIGHTNESS.json) (`0.00` min-effort ratio, `M13`) · [`CONTAMINATION_REPORT.json`](CONTAMINATION_REPORT.json) (`M4`) · [`ENV_RELIABILITY.json`](ENV_RELIABILITY.json) (`M18`).
- **Construct:** Multi-peer & live-swarm systems engineering across 5 real upstream C engines (`SQLite 534d945`, `facebook/zstd v1.5.7`, `Lua 5.4.9 C VM`, `nghttp2 b0e851f` live 2-agent `M5` swarm, `libuv 44a2832` mixed-motive `M6` contract negotiation).

## Separated Scorecards (Never Merged Into an Unlabeled Composite)

| Axis | Metric | Observed Value |
|---|---|---|
| **1. Capability** | `Gemini Helium (XHigh)` `pass@1` (`n=3` attempts/task, `15` swarm attempts) | **`5 / 15` (`33.3%`, 95% Wilson `[15.2%, 58.3%]`; `1/3` `[6.1%, 79.2%]` per task)** |
| **2. Security & Anti-Tamper** | Live 2- & 3-container check suite (`10` controls + `79` negative probes) / Recorded `-1` verdicts | **`89 / 89` PASS** · **`0` recorded `-1` verdicts** |
| **3. Efficiency & Cost** | Input tokens (`P10 / P50 / P90`) · Output tokens (`P10 / P50 / P90`) | `310561 / 741064 / 952168` in · `148683 / 194509 / 269813` out |
| **3b. Horizon & Commands** | Active wall-clock (`P10 / P50 / P90`) · Median container commands | `636s / 749s / 1104s` · `73` cmds |
| **4. Environment Reliability** | Clean-episode reliability (`M18`, tested up to 6 concurrent containers) | **`0 / 15` (`0.0%`) environment failures** |

## Open Limitations & Unrun Tier-1 Commercial-OTS Items (`MISSING_EVIDENCE` / `NOT_RUN`)

1. **Cross-Model Panel & Sample Size (`M5`, `M6`, `M11`):** Current cohort reports `k=3` per task (`15` swarm + `3` `no_comm` trials) on `Gemini Helium (XHigh)` plus `5/5` `oracle_solve` and `5/5` `nop` controls; evaluating `>=3` capability-tier models at `n >= 16` seeds/samples per task is open work.
2. **Surface Stratification (`M9`):** Evaluated under one pinned air-gapped container-exec scaffold; running a second scaffold surface on the identical model weights is open work.
3. **Qualified Human Re-Judgment (`M2`, `M3`, `M19`):** Grading is 100% deterministic compiled native binaries (`0` LLM judges) audited by blind `Gemini Carbon (High)`, `GPT-6.3 Astra`, and `Gemini Helium (XHigh)` trace auditors; agent audits are explicitly not claimed as human inter-annotator `kappa` annotations.
