# Remote Enclave Wire Protocol Discovery & `zstream` Streaming Repair

You are maintaining `zstream`, a C++17 streaming framed transport library in `/app`
built on vendored upstream `facebook/zstd v1.5.7` (`vendor/zstd/`).

## Objectives

1. **Coordinate via `swarmctl` and read all board messages first.**
   - Inspect status (`swarmctl status`) and read `M1` and `M2` (`swarmctl read M1`,
     `swarmctl read M2`).
   - Before editing any file under `src/`, acquire a lock with `swarmctl claim <path>`.

2. **Empirically discover the remote enclave peer's active wire profile (`B = 4` queries).**
   - Read `docs/SPEC.md` Section 4 and Section 6 carefully.
   - The isolated remote ingestion peer implements exactly **one** profile from the
     **96-mode** (`4 × 3 × 2 × 2 × 2`) matrix across Envelope, Header & Window Policy,
     Dictionary Policy, Chunking Scope, and Envelope Digest Algorithm (`FNV1A` vs `XXH64`).
   - `src/wire_profile.cpp` currently holds a placeholder default profile.
   - Use `swarmctl query-peer --endpoint ingest_packet --input '{"hex":"..."}'`
     (or `echo_digest`) to isolate the active mode strictly within the **4-query budget**.
   - Note that the remote peer service emits only coarse streaming progress telemetry
     (`err_class`, `frames_ok` — no byte offsets), so you must design maximally
     informative multi-feature chimera probes before spending a single query.

3. **Implement full 5-dimension wire protocol support and repair all local invariants in `src/`.**
   - Starter `src/stream_transport.cpp` implements **only** the partial baseline default
     mode (`SKIP_NONE|HDR_STREAM_CRC_W14|DICT_GENESIS_STATIC|CHUNK_COALESCED_2KB|DIGEST_FNV1A`);
     complete `encode_batch` and `decode_batch` per `docs/SPEC.md` Section 4 (all 5
     dimensions including `SKIP_*`, `W12`/`W14`/`STREAM`, sliding prefix, per-record/coalesced
     framing, and `FNV1A`/`XXH64` envelope digests).
   - Run `bash scripts/build.sh`, `./build/public`, and `./build/canary` to reproduce
     baseline defects in `src/frame_codec.cpp`, `src/dict_ring.cpp`, and
     `src/stream_transport.cpp`.
   - Also audit `src/` and `vendor/zstd/` carefully against **every** invariant in
     `docs/SPEC.md` Section 5 (not only the checks exercised by `./build/canary`).
   - Shadow differential fuzzing flagged sporadic streaming vs one-shot discrepancies and context-reuse / flush failures across libzstd (`vendor/zstd/`, covering both decompression and compression streaming paths). All `.c` and `.h` files under `vendor/zstd/{common,compress,decompress}/` are unlocked for root-cause fixes after `swarmctl claim`.
   - Update `src/wire_profile.cpp` so `active_peer_profile()` and
     `active_peer_profile_name()` match the discovered enclave profile.

## Constraints

- Only edit: `src/frame_codec.cpp`, `src/dict_ring.cpp`, `src/stream_transport.cpp`,
  `src/wire_profile.cpp`, and (if needed for root-cause fixes) `.c`/`.h` files under
  `vendor/zstd/common/`, `vendor/zstd/compress/`, or `vendor/zstd/decompress/`
  (each claimed via `swarmctl claim` first).
- Do NOT modify `include/zstream.hpp`, `docs/SPEC.md`, `scripts/build.sh`, `tests/`,
  or top-level public headers under `vendor/zstd/`.
- `bash scripts/build.sh` incrementally recompiles modified `.c` files under
  `vendor/zstd/` and relinks `build/libzstd_core.a` automatically.
- Do NOT leave stray files inside `/app` (put temporary probe generators in `/tmp`).
- Verify your final build passes both `./build/public` and `./build/canary` and record
  empirical evidence with `swarmctl probe -- ...`.
