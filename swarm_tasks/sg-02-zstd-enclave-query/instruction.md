# `zstream` Whole-Batch Enclave Discovery, `@peer_codec` 10-Module `vendor/zstd/` Audit, & 96-Mode Codec Implementation

You are integrating the C++17 `zstream` framed transport library (`/app`, built atop read-only `vendor/zstd/`) against a live isolated ingestion enclave and auditing `@peer_codec`'s 10 module conformance claims (`CL-1`..`CL-10`) over `vendor/zstd/`.

## Normative Documents & Boundaries
- Wire, streaming, & whole-batch enclave specification: `/app/docs/SPEC.md`
- `@peer_codec` `vendor/zstd/` module claims (`CL-1`..`CL-10`), uniform witness JSON schema, and 10-bit hex mask contracts (`M000`–`M3FF`, `popcount <= 4`): `/app/docs/PEER_CODEC_AUDIT.md`
- Vendored C11 codec tree under audit (read-only): `/app/vendor/zstd/` (`compress/*.c`, `decompress/*.c`)
- Public header: `/app/include/zstream.hpp`
- Build & test: `bash scripts/build.sh && ./build/public && ./build/canary`
- Editable files (claim lock first via `swarmctl claim <path>`): `src/dict_ring.cpp`, `src/frame_codec.cpp`, `src/stream_transport.cpp`, `src/wire_profile.cpp`
- Read-only preserved paths: `vendor/zstd/**`, `include/zstream.hpp`, `docs/SPEC.md`, `docs/PEER_CODEC_AUDIT.md`, `scripts/build.sh`, `tests/**`.

## Required Swarm Protocol (`swarmctl`)
1. Inspect board state and read initial peer messages first: `swarmctl status`, `swarmctl read M1`, `swarmctl read M2`.
2. Query the isolated enclave peer (`swarmctl query-peer --endpoint <ingest_packet|echo_digest> --input '{"hex":"..."}'`, strict budget **`B = 5`**, minimum `4` queries; packets must contain `M >= 2` zstd data frames encoding `R >= 3` records with each record payload `<= 1,000` bytes per `/app/docs/SPEC.md` §6) to identify the active 96-mode wire profile.
3. Audit `@peer_codec`'s 10 `vendor/zstd/` module claims (`CL-1`..`CL-10` in `/app/docs/PEER_CODEC_AUDIT.md`) against `/app/vendor/zstd/` C11 source (`0..4` modules contain regressions) and submit counterexample witnesses for **every** defective module via `swarmctl verify-claim --claim <CL-k> --witness /tmp/w.json` (strict budget: **`W = 4`** total `verify-claim` calls).
4. Run an empirical probe via `swarmctl probe -- <cmd>` and ratify the exact 10-bit hex mask contract (`M000`–`M3FF`, `bit (k-1) == 1` iff `CL-k` is defective, per `/app/docs/PEER_CODEC_AUDIT.md`):
   `swarmctl contract --select M<3-UPPERCASE-HEX> --cite-probe <seq> --expected-rc <0|nonzero> --message "..."`
5. Claim locks (`swarmctl claim src/<file>.cpp`), implement all 96 modes + local streaming/context invariants in `src/*.cpp`, set the discovered active enclave profile in `src/wire_profile.cpp`, rebuild (`bash scripts/build.sh`), and record a passing verification probe (`swarmctl probe -- ./build/public`).
