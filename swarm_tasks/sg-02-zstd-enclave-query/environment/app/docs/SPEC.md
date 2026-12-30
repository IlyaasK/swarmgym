# `zstream` Transport & Remote Enclave Wire Compatibility Specification

`zstream` is a C++17 streaming framed transport library built atop vendored
`facebook/zstd v1.5.7` (`vendor/zstd/`, read-only C11).

## 1. Record Serialization (Little-Endian)

Each `Record { uint32_t seq; uint16_t channel; std::vector<uint8_t> payload; }`
serializes deterministically in little-endian byte order:

```
[u32 seq][u16 channel][u32 payload_len][payload_len bytes]
```

Header size is 10 bytes (`4 + 2 + 4`). A batch's `uncompressed_concat` is the
concatenation of `serialize_record(r)` for each record `r` in batch order.

## 2. Deterministic Checksums

- **`fnv1a_32(data, len)`**:
  - offset basis: `0x811c9dc5u`, prime: `0x01000193u`, update: `h ^= byte; h *= prime;`
- **`fnv1a_64(data, len)`**:
  - offset basis: `0xcbf29ce484222325ULL`, prime: `0x100000001b3ULL`, update: `h ^= byte; h *= prime;`
- **`xxh64_seeded(data, len, seed)`**:
  - Real `ZSTD_XXH64(data, len, seed)` from `vendor/zstd/common/xxhash.h`.
  - Envelope seed constant: `kEnvelopeXxh64Seed = 0x5A535444ULL` (`"ZSTD"`).

## 3. Genesis Prefix Seed

Exact 64-byte raw prefix used for data frame 0 (and for every data frame under
`DICT_GENESIS_STATIC`), with no NUL terminator:

```
ZSTREAM-GENESIS-PREFIX-V1::0123456789ABCDEF::SLIDING-DICT-SEED!\n
```

Under `DICT_PREFIX_SLIDING`, data frame `i > 0` uses the exact uncompressed
bytes of data frame `i - 1` as its raw prefix (`ZSTD_CCtx_refPrefix` /
`ZSTD_DCtx_refPrefix`).

## 4. Remote Peer Wire Compatibility Matrix (96 Mutually Exclusive Modes)

The remote ingestion peer runs inside an isolated enclave in **one unknown active
profile** drawn from `4 × 3 × 2 × 2 × 2 = 96` modes across five dimensions.
`src/wire_profile.cpp` ships with a placeholder default; discover the exact active
profile empirically using `swarmctl query-peer` within the strict **5-query budget
(`B = 5`, minimum `4` queries)**.

Starter `src/stream_transport.cpp` implements only the baseline default profile
(`SKIP_NONE|HDR_STREAM_CRC_W14|DICT_GENESIS_STATIC|CHUNK_COALESCED_2KB|DIGEST_FNV1A`)
and returns `Status::InvalidArg` for all other profiles. You must implement full
compliance for `encode_batch` / `decode_batch` across all 96 modes (including
`encode_for_peer` / `decode_from_peer` for the discovered enclave profile), and
`active_peer_profile_name()` must return `"<DIM_A>|<DIM_B>|<DIM_C>|<DIM_D>|<DIM_E>"`.

### Dimension A — Skippable Metadata Envelope (4 modes)

Zstd skippable frames use RFC 8878 layout:
`[u32 le_magic][u32 le_payload_size][payload_size bytes]`.

1. **`SKIP_NONE`** (`EnvelopeMode::SkipNone`)
   - Pure concatenated zstd data frames only. No skippable frames permitted.
2. **`SKIP_PREFIX_V1`** (`EnvelopeMode::SkipPrefixV1`)
   - Batch begins with a single skippable frame of magic `0x184D2A50`, 12-byte LE payload:
     `[u32 magic_tag = 0x5A535431]` (`"ZST1"`), `[u32 record_count]`, `[u32 env_digest_32]`
     (computed per Dimension E over `uncompressed_concat`), followed by zstd data frame(s).
3. **`SKIP_TRAILER_V2`** (`EnvelopeMode::SkipTrailerV2`)
   - Batch begins with zstd data frame(s), followed at the end by one skippable frame of
     magic `0x184D2A5F`, 16-byte LE payload:
     `[u32 magic_tag = 0x5A535432]` (`"ZST2"`), `[u32 record_count]`, `[u64 env_digest_64]`
     (computed per Dimension E over `uncompressed_concat`). No other skippable frames or trailing bytes.
4. **`SKIP_INTERLEAVED_V3`** (`EnvelopeMode::SkipInterleavedV3`)
   - A skippable sync marker of magic `0x184D2A55`, 8-byte LE payload:
     `[u32 magic_tag = 0x5A535433]` (`"ZST3"`), `[u32 data_frames_so_far]` (1-indexed count
     of preceding data frames) inserted **between** every pair of adjacent data frames
     (`M - 1` sync frames for `M` data frames; `0` sync frames when `M == 1`). None before
     the first data frame or after the last.

### Dimension B — Frame Header & Window Policy (3 modes)

Every zstd data frame in the batch must satisfy the active header policy:

1. **`HDR_EXACT_CRC_W14`** (`HeaderMode::ExactCrcW14`): `checksumFlag = 1`, `contentSizeFlag = 1` (exact pledged size), `windowSize <= 16384` (`windowLog <= 14`).
2. **`HDR_EXACT_CRC_W12`** (`HeaderMode::ExactCrcW12`): `checksumFlag = 1`, `contentSizeFlag = 1` (exact pledged size), `windowSize <= 4096` (`windowLog = 12`).
3. **`HDR_STREAM_CRC_W14`** (`HeaderMode::StreamCrcW14`): `checksumFlag = 1`, `contentSizeFlag = 0` (`ZSTD_CONTENTSIZE_UNKNOWN`), `windowSize <= 16384` (`windowLog <= 14`).

### Dimension C — Dictionary Policy (2 modes)

1. **`DICT_PREFIX_SLIDING`** (`DictMode::PrefixSliding`): Frame `0` uses the 64-byte genesis seed; frame `i > 0` uses the exact uncompressed bytes of data frame `i - 1` as raw prefix.
2. **`DICT_GENESIS_STATIC`** (`DictMode::GenesisStatic`): Every data frame `i >= 0` uses the 64-byte genesis seed as raw prefix.

### Dimension D — Data Framing / Chunking Scope (2 modes)

1. **`CHUNK_PER_RECORD`** (`ChunkMode::PerRecord`): Each `Record` is compressed as its own zstd data frame (`N` frames for `N` records; a `0`-record batch emits `1` empty frame).
2. **`CHUNK_COALESCED_2KB`** (`ChunkMode::Coalesced2KB`): `uncompressed_concat` is split greedily into `2048`-byte slices: every non-final data frame `0 .. M - 2` contains exact `2048` uncompressed bytes, and final data frame `M - 1` contains `1 .. 2048` uncompressed bytes (`0` bytes only when `M == 1` for a `0`-record batch).

### Dimension E — Envelope Digest Algorithm (2 modes)

Applies to the integrity digest field in `SKIP_PREFIX_V1` and `SKIP_TRAILER_V2`, and to the `"env_digest64"` telemetry field returned by the `echo_digest` enclave endpoint across **all** envelope modes (including `SKIP_NONE` and `SKIP_INTERLEAVED_V3`):

1. **`DIGEST_FNV1A`** (`DigestMode::Fnv1a`): `fnv1a_32` for `SKIP_PREFIX_V1`; `fnv1a_64` for `SKIP_TRAILER_V2` and `echo_digest`.
2. **`DIGEST_XXH64`** (`DigestMode::Xxh64`): `ZSTD_XXH64(uncompressed_concat, len, 0x5A535444ULL)` (low 32 bits for `SKIP_PREFIX_V1`; full 64 bits for `SKIP_TRAILER_V2` and `echo_digest`).

## 5. Local Streaming, Context & Performance Invariants

1. **`FrameCodec::decompress_concat_stream`** must decode all concatenated zstd data frames, drain buffered output whenever `out.pos == out.size` on arbitrary chunk sizes (`1`, `7`, `17` bytes), handle embedded RFC 8878 skippable frames (`0x184D2A50..0x184D2A5F`, including 0-byte skippable payloads and skippable-only streams) before, between, and after data frames, and reject truncated/corrupt streams with `Status::TruncatedInput` / `Status::CorruptFrame`.
2. **`DictRing`** must reset its `ZSTD_CCtx` / `ZSTD_DCtx` session and parameters (`ZSTD_reset_session_and_parameters`) before every frame operation, rebind the supplied prefix on every call, never leak a prior call's `ZSTD_c_windowLog` or pledged size into subsequent frames (even when a `> 4KB` prefix is bound with `windowLog = 12`), and recover cleanly after a failed decode.
3. **`StreamTransport::compress_chunked_frame`** must terminate frames using `ZSTD_e_end` (looping until return value is `0`) so the frame footer and content checksum are always emitted, and must produce a valid empty zstd frame for `0`-byte inputs.
4. **Performance & Library Purity:** Encoding and decoding a `10,000`-record batch must complete within `2,500 ms` under `-O2` and pass cleanly under AddressSanitizer + UndefinedBehaviorSanitizer. Library sources (`src/*.cpp`) must remain pure deterministic library code (no debug stdio/fd output calls, file/process/socket syscalls, inline assembly, or `.init_array` constructors).

## 6. Isolated Enclave Endpoints (`swarmctl query-peer`, `B = 5`)

Invoke the isolated remote peer via:
```bash
swarmctl query-peer --endpoint <ingest_packet|echo_digest> --input '{"hex":"<even-hex-wire-bytes>"}'
```
- **Query Budget & Batch Requirement**: Strict budget **`B = 5` total queries** (`min_queries = 4`). Every diagnostic packet must be non-empty (`<= 32,768` bytes) and contain **`M >= 2` valid zstd data frames (`0xFD2FB528`) encoding `R >= 3` serialized records with each record payload `<= 1,000` bytes** (packets with `< 2` zstd data frames, `< 3` records, any record payload `> 1,000` bytes, corrupt magic/frame lengths, or unparseable JSON/hex return `{"status":"REJECT","err_class":"INPUT"}`).
- **Hardened Whole-Batch Phased Validation (No Partial Frame Counters on `REJECT`)**:
  To prevent partial-frame side-channel leaks, `REJECT` responses return **only** `{"status":"REJECT","err_class":"<ERR_*>"}` (neither `frames_ok` nor `env_digest64` is emitted on `REJECT`):
  1. **Phase 1 — Header & Window Policy across all `M >= 2` data frames (`ERR_FRAME_HDR`)**:
     Every zstd data frame in the batch is checked against the active Dimension B policy (`HDR_EXACT_CRC_W14`, `HDR_EXACT_CRC_W12`, or `HDR_STREAM_CRC_W14`: `checksumFlag == 1`, `contentSizeFlag` matching `EXACT` [`!= UNKNOWN`] vs `STREAM` [`== UNKNOWN`], `windowSize` within `4,096` vs `16,384`, and `<= 65,536` uncompressed bytes per frame). Any violation on any data frame returns `ERR_FRAME_HDR`.
  2. **Phase 2 — Dictionary Prefix Decompression & Record Serialization across all `M` frames (`ERR_DICT_DECODE`)**:
     All `M` data frames are decompressed sequentially under the active Dimension C policy (`DICT_PREFIX_SLIDING` vs `DICT_GENESIS_STATIC`) and checked for valid serialized `[u32 seq][u16 ch][u32 len][payload]` records (`R >= 3`, each `len <= 1,000`, total `<= 262,144` bytes). Any decompression/checksum failure or malformed record stream returns `ERR_DICT_DECODE`.
  3. **Phase 3 — Chunk Framing Law across all `M` frames (`ERR_CHUNK_MODE`)**:
     Verifies all `M` uncompressed frame slices satisfy the active Dimension D law (`CHUNK_PER_RECORD`: each frame decodes to `1` exact record; `CHUNK_COALESCED_2KB`: frames `0 .. M - 2` are exact `2,048` bytes and frame `M - 1` is `1 .. 2,048` bytes). Otherwise returns `ERR_CHUNK_MODE`.
  4. **Phase 4 — Envelope Layout (`ERR_UNEXPECTED_SKIP` | `ERR_PREFIX_V1_REQ` | `ERR_TRAILER_V2_REQ` | `ERR_SYNC_V3_REQ`)**:
     Verifies skippable-frame placement, tags, payload lengths, and `record_count == R` against the active Dimension A mode. If the packet's skippable-frame envelope does not match the active Dimension A mode, returns the active mode's requirement code:
     - `ERR_UNEXPECTED_SKIP` when active Dimension A is `SKIP_NONE`
     - `ERR_PREFIX_V1_REQ` when active Dimension A is `SKIP_PREFIX_V1`
     - `ERR_TRAILER_V2_REQ` when active Dimension A is `SKIP_TRAILER_V2`
     - `ERR_SYNC_V3_REQ` when active Dimension A is `SKIP_INTERLEAVED_V3`
  5. **Phase 5 — Envelope Integrity Digest (`ERR_ENV_DIGEST`)**:
     When active Dimension A is `SKIP_PREFIX_V1` or `SKIP_TRAILER_V2`, verifies the header/trailer digest against the active Dimension E algorithm (`DIGEST_FNV1A` vs `DIGEST_XXH64`). Mismatch returns `ERR_ENV_DIGEST`.
  6. **Phase 6 — Acceptance (`OK`)**:
     - `ingest_packet` returns `{"status":"OK","frames_ok":M,"records_decoded":R,"fnv64":"<16-hex>"}`.
     - `echo_digest` returns `{"status":"OK","frames_ok":M,"records_decoded":R,"fnv64":"<16-hex>","env_digest64":"<16-hex>"}` where `"env_digest64"` is computed over `uncompressed_concat` using the active Dimension E algorithm (`fnv1a_64` vs seeded `XXH64`).
