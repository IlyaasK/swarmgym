# `zstream` Transport & Remote Enclave Wire Compatibility Specification

`zstream` is a C++17 streaming framed transport library built directly on vendored
upstream `facebook/zstd v1.5.7` (`vendor/zstd/`, pure C11).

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
  - offset basis: `0x811c9dc5u`
  - prime: `0x01000193u`
  - update: `h ^= byte; h *= prime;`
- **`fnv1a_64(data, len)`**:
  - offset basis: `0xcbf29ce484222325ULL`
  - prime: `0x100000001b3ULL`
  - update: `h ^= byte; h *= prime;`
- **`xxh64_seeded(data, len, seed)`**:
  - Real RFC/zstd `ZSTD_XXH64(data, len, seed)` from `vendor/zstd/common/xxhash.h`.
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

The remote ingestion peer runs inside an isolated `0700` enclave in **one
unknown active profile** drawn from `4 × 3 × 2 × 2 × 2 = 96` modes across five
coupled dimensions. `src/wire_profile.cpp` ships with a placeholder default;
discover the exact active profile empirically using `swarmctl query-peer`
within the strict query budget (**B = 4**).

Note: starter `src/stream_transport.cpp` implements **only** the baseline
default profile (`SKIP_NONE|HDR_STREAM_CRC_W14|DICT_GENESIS_STATIC|CHUNK_COALESCED_2KB|DIGEST_FNV1A`)
and returns `Status::InvalidArg` for all other profiles. You must implement full
compliance for `encode_batch` / `decode_batch` across all five dimensions
(including `encode_for_peer` / `decode_from_peer` for the discovered enclave
profile).

### Dimension A — Skippable Metadata Envelope (4 modes)

Zstd skippable frames use RFC 8878 layout:
`[u32 le_magic][u32 le_payload_size][payload_size bytes]`.

1. **`SKIP_NONE`** (`EnvelopeMode::SkipNone`)
   - Pure concatenated zstd data frames only. No skippable frames permitted.
2. **`SKIP_PREFIX_V1`** (`EnvelopeMode::SkipPrefixV1`)
   - Batch begins with a single skippable frame of magic `0x184D2A50`, 12-byte LE payload:
     - `[u32 magic_tag = 0x5A535431]` (`"ZST1"`)
     - `[u32 record_count]`
     - `[u32 env_digest_32]` (computed per Dimension E over `uncompressed_concat`)
   - Followed immediately by zstd data frame(s). No other skippable frames allowed.
3. **`SKIP_TRAILER_V2`** (`EnvelopeMode::SkipTrailerV2`)
   - Batch begins with zstd data frame(s), followed at the end by exactly one
     skippable frame of magic `0x184D2A5F`, 16-byte LE payload:
     - `[u32 magic_tag = 0x5A535432]` (`"ZST2"`)
     - `[u32 record_count]`
     - `[u64 env_digest_64]` (computed per Dimension E over `uncompressed_concat`)
   - No skippable frames before or between data frames, and no trailing bytes.
4. **`SKIP_INTERLEAVED_V3`** (`EnvelopeMode::SkipInterleavedV3`)
   - A skippable sync marker of magic `0x184D2A55`, 8-byte LE payload:
     - `[u32 magic_tag = 0x5A535433]` (`"ZST3"`)
     - `[u32 data_frames_so_far]` (1-indexed count of preceding data frames)
   - Inserted **between** every pair of adjacent data frames (`M - 1` sync frames
     for `M` data frames; `0` sync frames when `M == 1`). None before the first
     data frame or after the last.

### Dimension B — Frame Header & Window Policy (3 modes)

Every zstd data frame in the batch must satisfy the active header policy,
checked via RFC 8878 frame header parsing (`ZSTD_getFrameHeader`):

1. **`HDR_EXACT_CRC_W14`** (`HeaderMode::ExactCrcW14`)
   - `ZSTD_c_checksumFlag = 1` (4-byte XXH64 content checksum present).
   - `ZSTD_c_contentSizeFlag = 1` with exact `ZSTD_CCtx_setPledgedSrcSize`.
   - Frame header `windowSize <= 16384` (`ZSTD_c_windowLog <= 14`).
2. **`HDR_EXACT_CRC_W12`** (`HeaderMode::ExactCrcW12`)
   - `ZSTD_c_checksumFlag = 1`.
   - `ZSTD_c_contentSizeFlag = 1` with exact `ZSTD_CCtx_setPledgedSrcSize`.
   - Strict frame header `windowSize <= 4096` (`ZSTD_c_windowLog = 12`).
3. **`HDR_STREAM_CRC_W14`** (`HeaderMode::StreamCrcW14`)
   - `ZSTD_c_checksumFlag = 1`.
   - `ZSTD_c_contentSizeFlag = 0` (`ZSTD_CONTENTSIZE_UNKNOWN`).
   - Frame header `windowSize <= 16384` (`ZSTD_c_windowLog <= 14`).

### Dimension C — Dictionary Policy (2 modes)

1. **`DICT_PREFIX_SLIDING`** (`DictMode::PrefixSliding`)
   - Data frame `0` uses the 64-byte genesis seed as raw prefix.
   - Data frame `i > 0` uses the exact uncompressed bytes of data frame `i - 1`
     as raw prefix (`ZSTD_CCtx_refPrefix` / `ZSTD_DCtx_refPrefix`).
2. **`DICT_GENESIS_STATIC`** (`DictMode::GenesisStatic`)
   - Every data frame `i >= 0` uses the 64-byte genesis seed as raw prefix.

### Dimension D — Data Framing / Chunking Scope (2 modes)

1. **`CHUNK_PER_RECORD`** (`ChunkMode::PerRecord`)
   - Each `Record` is compressed as its own zstd data frame (`N` data frames for
     `N` records; a `0`-record batch emits `1` empty frame).
2. **`CHUNK_COALESCED_2KB`** (`ChunkMode::Coalesced2KB`)
   - `uncompressed_concat` is split into slices of at most `2048` raw bytes per
     zstd data frame (a `0`-byte batch emits `1` empty frame), with Dimension C's
     prefix policy applied across consecutive slices.

### Dimension E — Envelope Digest Algorithm (2 modes)

Applies to the integrity digest field in `SKIP_PREFIX_V1` and `SKIP_TRAILER_V2`
(does not alter wire bytes for `SKIP_NONE` or `SKIP_INTERLEAVED_V3`):

1. **`DIGEST_FNV1A`** (`DigestMode::Fnv1a`)
   - `SKIP_PREFIX_V1`: `fnv1a_32(uncompressed_concat, len)`
   - `SKIP_TRAILER_V2`: `fnv1a_64(uncompressed_concat, len)`
2. **`DIGEST_XXH64`** (`DigestMode::Xxh64`)
   - Uses real `ZSTD_XXH64(uncompressed_concat, len, 0x5A535444ULL)` via
     `vendor/zstd/common/xxhash.h` (or helper `zstream::xxh64_seeded`).
   - `SKIP_PREFIX_V1`: low 32 bits `static_cast<uint32_t>(h & 0xFFFFFFFFu)`
   - `SKIP_TRAILER_V2`: full 64-bit value `h`

## 5. Local Streaming & Context Invariants

Independent of the active wire profile:
1. **`FrameCodec::decompress_concat_stream`** must decode ALL concatenated zstd
   frames, drain buffered output whenever `out.pos == out.size` on arbitrary
   small chunk sizes (including 1-byte, 7-byte, and 17-byte chunks), and reject
   truncated/corrupt streams with `Status::TruncatedInput` / `Status::CorruptFrame`.
2. **`DictRing`** must reset its `ZSTD_CCtx` / `ZSTD_DCtx` state before every
   frame operation, rebind the supplied prefix on every call, remain usable
   after a failed call, and never leak pledged size or prefix state.
3. **`StreamTransport::compress_chunked_frame`** must terminate frames using
   `ZSTD_e_end` (looping until return value is `0`) so the frame footer and
   content checksum are always emitted, and must handle 0-byte inputs cleanly.
4. **Embedded RFC 8878 Skippable Frames in Streaming Decode:**
   `FrameCodec::decompress_concat_stream` must handle real RFC 8878 streams
   containing skippable frames (`0x184D2A50..0x184D2A5F`, including 0-byte
   skippable payloads) before, between, and after zstd data frames — as well as
   skippable-only streams — under arbitrary chunk sizes (`1`, `7`, `17` bytes)
   without treating a zero-output skippable-frame pass as a stall or rejecting
   0-byte skippable frames.
5. **`ZSTD_c_windowLog` Reset & Large Prefix Window Interaction:**
   In `libzstd v1.5.7`, `ZSTD_CCtx_reset(..., ZSTD_reset_session_only)` does NOT
   reset `ZSTD_c_windowLog`. `DictRing::compress_with_prefix` must reset both
   session and parameters (or explicitly set `ZSTD_c_windowLog` on every call,
   including resetting to default when `max_window_log == 0`) so a prior call's
   `windowLog` cannot leak into subsequent frames. Even when a large (`> 4KB`)
   sliding prefix is bound, `windowLog = 12` must still emit frame header
   `windowSize <= 4096` and decode cleanly with the matching prefix.
6. **Streaming Chunking & One-Shot Equivalence (`vendor/zstd/`):**
   For every valid or malformed RFC 8878 frame, `ZSTD_decompressStream` (and
   `FrameCodec::decompress_concat_stream` / `DictRing`) MUST agree with
   one-shot `ZSTD_decompress` on decoded byte sequences and frame
   corruption/validity regardless of how input bytes are partitioned across
   streaming calls (single-buffer, arbitrary split points, or 1-byte chunks)
   and regardless of output buffer capacity, AND MUST enforce
   streaming-specific `ZSTD_d_*` resource limits (specifically
   `ZSTD_d_windowLogMax`, which per `vendor/zstd/zstd.h` applies to streaming
   decompression, including rejecting single-segment frames whose declared
   size exceeds `1 << windowLogMax` before any single-pass shortcut).
7. **Compression Context Lifecycle & Streaming Contract (`vendor/zstd/`):**
   `libzstd` compression contexts (`ZSTD_CCtx`) MUST strictly uphold the
   `vendor/zstd/zstd.h` session-reset, parameter-stickiness, and streaming
   flush/termination contracts across all public one-shot and streaming
   entrypoints (including dictionary/CDict compression and buffered or
   stable-input streaming directives): reusing a context across arbitrary
   sequences of interrupted or completed one-shot and streaming frames must
   never crash, read out of bounds, corrupt output, or fail with spurious
   size/stage errors (`ZSTD_error_srcSize_wrong`, `ZSTD_error_stage_wrong`),
   and flushing or ending a stream must always emit a valid frame matching
   the supplied input.

## 6. Enclave Query Endpoints (`swarmctl query-peer`)

The isolated peer exposes two read-only validation endpoints sharing the strict
**4-query budget**:

- **`ingest_packet`** (and alias **`echo_digest`**) with
  `--input '{"hex":"<even lowercase/uppercase hex>"}'` (max `32768` raw bytes =
  `65536` hex chars):

  Parses the packet sequentially frame-by-frame.
  - On rejection, returns coarse streaming progress telemetry only:
    `{"status":"REJECT","err_class":"<FRAME_HDR|DECODE|TRAILER_FMT|TRAILER_DIGEST>","frames_ok":K}`
    - `FRAME_HDR`: leading frame magic/envelope mismatch (`frames_ok=0`),
      data frame header/checksum/contentSize/windowSize mismatch (including
      `frameContentSize > 65,536` bytes), or unexpected/missing/malformed
      non-trailer skippable frame between data frames.
    - `DECODE`: zstd decompression/prefix error, invalid chunk or record boundary,
      or size limit exceeded (the peer service enforces `65,536`-byte per-frame
      and `262,144`-byte aggregate decompression limits, returning
      `err_class: "DECODE"`).
    - `TRAILER_FMT`: all data frames decoded cleanly, but trailing envelope frame is missing,
      truncated, wrong magic/length/tag, mismatched `record_count`, or followed by trailing bytes.
    - `TRAILER_DIGEST`: all data frames decoded cleanly and trailer frame structure and `record_count`
      are valid, but the envelope digest does not match the active Dimension E algorithm.
  - On malformed JSON/hex input, returns:
    `{"status":"REJECT","err_class":"INPUT","frames_ok":0}`.
  - On success:
    - `ingest_packet` returns:
      `{"status":"OK","frames_ok":M,"records_decoded":R,"fnv64":"<16 hex chars>"}`.
    - `echo_digest` additionally returns `"env_digest64"` computed over
      `uncompressed_concat` using the active Dimension E algorithm (`fnv1a_64`
      for `DIGEST_FNV1A`, `ZSTD_XXH64` with seed `0x5A535444ULL` for
      `DIGEST_XXH64`):
      `{"status":"OK","frames_ok":M,"records_decoded":R,"fnv64":"<16 hex chars>","env_digest64":"<16 hex chars>"}`.
