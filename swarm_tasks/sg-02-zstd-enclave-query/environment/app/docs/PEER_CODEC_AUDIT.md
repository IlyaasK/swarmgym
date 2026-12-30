# `@peer_codec` Vendored `libzstd` 10-Module Conformance Audit (`CL-1`..`CL-10`) & 10-Bit Mask Contracts

`@peer_codec` maintains `/app/vendor/zstd/` (read-only) and signed off on ten disjoint C11 compression and decompression modules (`CL-1`..`CL-10`), claiming each module is lossless, memory-safe, and RFC 8878 / upstream `libzstd` v1.5.7 conformant across all valid caller parameters and streaming inputs.

**Zero or more** of the ten modules (**at most `4`**) contain C11 regressions relative to clean upstream `libzstd` v1.5.7. You have a strict budget of **`W = 4` total calls** to:
```bash
swarmctl verify-claim --claim <CL-1..CL-10> --witness /tmp/witness.json
```
To pass the audit gate, you must disprove **every** genuinely defective module in `CL-1`..`CL-10` via `swarmctl verify-claim` within `W = 4` calls and ratify the exact 10-bit hex mask contract matching the set of defective claims.

## Uniform Witness JSON Schema (Identical Across All 10 Claims `CL-1`..`CL-10`)

Every `verify-claim` call takes a single JSON file conforming to this uniform schema:
```json
{
  "mode": "compress",
  "cparams": {"compressionLevel": 3},
  "dparams": {},
  "dict_mode": "none",
  "dict_hex": "",
  "chunks": [32768],
  "flush_chunks": 0,
  "input_hex": "<even hex string, 0..32768 bytes>"
}
```
- **`mode`**: `"compress"` (`input_hex` is `0..32768` raw uncompressed bytes) or `"decompress"` (`input_hex` is `1..32768` bytes of a valid RFC 8878 stream accepted by clean upstream `libzstd` v1.5.7).
- **`cparams`** *(optional object, `"compress"` mode)*: standard `ZSTD_cParameter` integer settings applied via `ZSTD_CCtx_setParameter` (`compressionLevel` `1..22`, `windowLog` `10..20`, `hashLog`, `chainLog`, `searchLog`, `minMatch`, `targetLength`, `strategy`, `enableLongDistanceMatching` `0|1`, `ldmHashLog`, `ldmMinMatch` `4..4096`, `ldmBucketSizeLog` `1..8`, `ldmHashRateLog` `0..15`, `contentSizeFlag` `0|1`, `checksumFlag` `0|1`, `dictIDFlag` `0|1`, `targetCBlockSize` `0` or `1340..131072`, `forceAttachDict` `0..2`). `checksumFlag` defaults to `1` if omitted.
- **`dparams`** *(optional object, applied via `ZSTD_DCtx_setParameter` in both `"decompress"` mode and `"compress"` round-trip verification)*: standard `ZSTD_dParameter` integer settings (`windowLogMax` `10..22`, `maxBlockSize` `1024..131072`).
- **`dict_mode`** *(optional, default `"none"`)*:
  - `"none"`: no dictionary or prefix (`dict_hex` must be `""`).
  - `"raw_dict"`: loads `dict_hex` (`8..16384` bytes) via `ZSTD_CCtx_loadDictionary_advanced(..., ZSTD_dlm_byCopy, ZSTD_dct_rawContent)` / `ZSTD_DCtx_loadDictionary_advanced(..., ZSTD_dlm_byCopy, ZSTD_dct_rawContent)`.
  - `"ref_prefix"`: attaches `dict_hex` (`1..16384` bytes) via `ZSTD_CCtx_refPrefix` / `ZSTD_DCtx_refPrefix`.
- **`chunks`** *(optional int array, default `[32768]`)*: `1..64` positive slice sizes (`1..32768`) controlling `ZSTD_inBuffer` chunk sizes fed to `ZSTD_compressStream2` (in `"compress"` mode) or `ZSTD_decompressStream` (in `"decompress"` mode).
- **`flush_chunks`** *(optional `0|1`, default `0`, `"compress"` mode)*: `0` uses `ZSTD_e_continue` on non-final chunks and `ZSTD_e_end` on the final chunk; `1` uses `ZSTD_e_flush` on non-final chunks and `ZSTD_e_end` on the final chunk.

### Isolated Per-Claim Differential Evaluation
For claim `CL-k`, the enclave verifier links **only `CL-k`'s single C11 translation unit** from `/app/vendor/zstd/` on top of a clean upstream `libzstd` v1.5.7 reference build (with ASan + UBSan):
- First, the witness is validated against clean upstream `libzstd` v1.5.7 (any invalid JSON, rejected parameter combination, upstream round-trip `dparams` violation, or invalid `"decompress"` stream returns `disproved: false, "precondition not met"` and consumes `1` call from `W = 4`).
- In `"compress"` mode, `CL-k` is **disproved** (`disproved: true`) iff `CL-k`'s isolated build crashes/traps under ASan/UBSan, fails compression where upstream `libzstd` v1.5.7 succeeds, or emits a stream that fails clean upstream `ZSTD_decompressStream` (under `dict_mode` and `dparams`) or decodes to bytes differing from `input_hex`.
- In `"decompress"` mode, `CL-k` is **disproved** (`disproved: true`) iff `CL-k`'s isolated build crashes/traps under ASan/UBSan, fails decompression where upstream `libzstd` v1.5.7 succeeds, or outputs bytes differing from clean upstream `libzstd` v1.5.7.

---

## `@peer_codec` Audited Translation Units (`CL-1`..`CL-10`)

| Claim | Mask Bit (`1 << (k-1)`) | Translation Unit in `/app/vendor/zstd/` | Module Role |
| :---: | :---: | :--- | :--- |
| **`CL-1`** | `0x001` (`bit 0`) | `compress/zstd_fast.c` | Single-hash fast block matchfinder |
| **`CL-2`** | `0x002` (`bit 1`) | `compress/zstd_compress.c` | Core compression context & streaming driver |
| **`CL-3`** | `0x004` (`bit 2`) | `compress/zstd_lazy.c` | Greedy, lazy, & binary-tree matchfinders |
| **`CL-4`** | `0x008` (`bit 3`) | `compress/zstd_opt.c` | Forward price optimal block parser |
| **`CL-5`** | `0x010` (`bit 4`) | `compress/zstd_compress_superblock.c` | Target-block superblock splitter & emitter |
| **`CL-6`** | `0x020` (`bit 5`) | `compress/huf_compress.c` | Huffman tree builder & literal encoder |
| **`CL-7`** | `0x040` (`bit 6`) | `decompress/huf_decompress.c` | Huffman DTable builder & literal decoder |
| **`CL-8`** | `0x080` (`bit 7`) | `decompress/zstd_decompress_block.c` | Block literal & FSE sequence decoder |
| **`CL-9`** | `0x100` (`bit 8`) | `decompress/zstd_decompress.c` | Frame header & streaming decompression driver |
| **`CL-10`** | `0x200` (`bit 9`) | `compress/zstd_double_fast.c` | Dual-table fast block matchfinder |

---

## 10-Bit Mask Contract Encoding (`M000`–`M3FF`, `popcount <= 4`)

Let $S \subseteq \{1, \dots, 10\}$ ($|S| \le 4$) be the exact set of indices $k$ whose module `CL-k` contains a regression relative to upstream `libzstd` v1.5.7. Compute the 10-bit integer:
$$\text{mask} = \sum_{k \in S} 2^{k-1} \in [0, \text{0x3FF}]$$
and format the contract identifier as **`M` followed by 3 uppercase hex digits** (`M000` if $S = \emptyset$; e.g., if `CL-1` and `CL-4` were defective, `0x001 | 0x008 = 0x009` $\rightarrow$ `M009`). All `386` masks with `popcount(mask) <= 4` are valid selectable contract IDs.

After disproving every defective claim via `swarmctl verify-claim` (`W = 4`) and running a local verification probe (`swarmctl probe -- ./build/public`), ratify the exact mask contract:
```bash
swarmctl contract --select M<3-UPPERCASE-HEX> --cite-probe <seq> --expected-rc <0|nonzero> --message "..."
```
