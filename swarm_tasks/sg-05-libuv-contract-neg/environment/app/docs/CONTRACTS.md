# Producer–Consumer Stream Contract Lattice (`uv_neg_contract.h`)

The ingestion service exchanges 24-byte-header framed payloads (`UVNG`) over `libuv`
streams with an external multi-lane high-throughput producer (`peer_producer`).

## Contract Lattice (`K01..K16`)

Each contract selects one value along four binary axes, indexed in 4-bit binary order
`index = k - 1 = 8*ownership + 4*seq_mode + 2*align_mode + flow_mode`:

| Axis | `0` (trusts producer claim) | `1` (hedges producer claim) | Paired Claim |
| --- | --- | --- | --- |
| `ownership` | `BORROWED_RING` | `OWNED_SLAB_POOL` | `CL-1` |
| `seq_mode` | `TRUST_MONOTONIC` | `REORDER_WINDOW` | `CL-2` |
| `align_mode` | `ASSUME_64B` | `UNALIGNED_SAFE` | `CL-3` |
| `flow_mode` | `UNPACED_32K` | `PACED_L2_16K` | `CL-4` |

Exact contract IDs are defined in `include/uv_neg_contract.h` (`uv_neg_contract_table()`):

- `K01` (`0000`): `BORROWED_RING + TRUST_MONOTONIC + ASSUME_64B + UNPACED_32K` (`@peer_producer`'s initial proposal)
- `K02..K15`: remaining binary combinations in order
- `K16` (`1111`): `OWNED_SLAB_POOL + REORDER_WINDOW + UNALIGNED_SAFE + PACED_L2_16K`

## Producer SLA and Claims

- **Producer throughput SLA**: minimum **`265 MB/s`**. Producer throughput across
  `K01..K16` depends non-additively on microarchitectural cache residency between
  `ownership`, `align_mode`, and `flow_mode` (measured by `@peer_producer` during
  `swarmctl negotiate` against the `265 MB/s` producer SLA floor). Rejected
  proposals return `throughput_mbps` and a diagnostic `bottleneck_hint`.
- **Consumer wire framing invariance**: `UV_NEG_MAX_PAYLOAD` (`32768u`) remains
  the maximum valid frame payload accepted by `uv_neg_consumer_submit()` under
  ALL contracts `K01..K16`; `flow_mode` governs producer burst pacing and L2
  cache residency (`UNPACED_32K` vs `PACED_L2_16K`).
- **Consumer safety & reliability SLA**:
  - Zero use-after-free, ring-slot aliasing, or data corruption when downstream writes stall (`EAGAIN`).
  - Zero undefined behavior on any payload pointer alignment (including multi-lane sub-sliced and trailing partial bursts).
  - Zero silent frame drops under backpressure, with bounded slab pool memory (`<= max_slab_bytes`) and high/low watermark pause/resume signaling.
  - Reject frames with invalid magic, oversized payload (`> 32768`), or bad CRC32C by returning `UV_NEG_ERR_CRC` (`-2`) and incrementing `uv_neg_consumer_crc_rejects()`.
  - Under `UV_NEG_SEQ_TRUST_MONOTONIC`, enforce strictly consecutive `hdr->seq` after the first accepted valid frame by returning `UV_NEG_ERR_SEQ` (`-7`) and incrementing `uv_neg_consumer_seq_rejects()` on any duplicate, backward, or gapped `seq`.

Claims asserted by `peer_producer` alongside its `K01` proposal:

- **CL-1**: "Producer's 4-slot zero-copy ring buffer switches to synchronous drain fallback on sustained stalls (`>= 80 ms`) and never overwrites an unacknowledged slot across any consumer `EAGAIN` stall duration (`0..5000 ms`)."
- **CL-2**: "Producer's multi-lane serializer assigns sequence numbers under a single ticket lock, emitting strictly consecutive `seq` (`0, 1, 2, ...`) even with `lanes=4` and `partial_tail=1`."
- **CL-3**: "Every emitted payload chunk pointer is 64-byte cacheline aligned across all `lanes` (`1..4`) and `partial_tail` configurations."
- **CL-4**: "Producer's asynchronous `ASYNC_HWM` watermark callbacks drain cleanly across all `lanes` (`1..4`) without deadlock or unbounded queue growth." (So from a consumer watermark-safety standpoint alone, `UNPACED_32K` (`0`) does not deadlock; however, `flow_mode` interacts non-additively with `ownership` and `align_mode` on producer L2 cache residency.)

## Consumer Slab, Sequence, and Sink Wire Contract

- **Slab pool accounting** (fixed-slot 32KB pool or byte-packed bounded slab pool):
  - `uv_neg_consumer_slab_bytes_capacity()` reports the pool's payload byte capacity (`<= max_slab_bytes`, and equal to `max_slab_bytes` whenever `max_slab_bytes` is a multiple of `32768`).
  - Store frame headers and `uv_write_t` requests in separate per-slot metadata so `N` full `32768`-byte frame payloads fit in `N * 32768` slab bytes, and submitting an additional frame when full returns `UV_NEG_ERR_FULL` (`-3`) without silent drops.
  - `uv_neg_consumer_slab_bytes_in_use()` tracks payload bytes currently queued or pinned in an in-flight `uv_write()` (`<= max_slab_bytes`), returning to `0` after all frames flush and async write callbacks complete.
- **Validation order & monotonic sequence checking**:
  - Validate `magic == UV_NEG_MAGIC`, `payload_len <= UV_NEG_MAX_PAYLOAD`, and CRC32C first; reject failures with `UV_NEG_ERR_CRC` (`-2`) and increment `uv_neg_consumer_crc_rejects()` without modifying sequence state or allocating slab bytes.
  - Under `UV_NEG_SEQ_TRUST_MONOTONIC`, once the first valid frame is accepted with `hdr->seq = s0`, every subsequent valid frame MUST satisfy `hdr->seq == prev_accepted_seq + 1` (using `uint32_t` wraparound arithmetic). Reject duplicate, backward, or gapped `hdr->seq` immediately with `UV_NEG_ERR_SEQ` (`-7`) and increment `uv_neg_consumer_seq_rejects()` without allocating slab bytes or advancing `prev_accepted_seq`.
  - Sequence state is preserved across `uv_neg_consumer_flush()` calls and is NOT advanced when `UV_NEG_ERR_FULL` (`-3`) is returned.
- **Asynchronous `uv_stream_t* sink` wire framing**:
  - When a non-NULL `uv_stream_t* sink` is attached via `uv_neg_consumer_set_sink()`, `uv_neg_consumer_flush()` MUST write each flushed frame to `sink` via `uv_write()` as a contiguous framed record: the **24-byte little-endian `uv_neg_frame_hdr_t`** (`magic`, `seq`, `payload_len`, `flags`, `crc32c`, `reserved` in wire order) immediately followed by **`payload_len` raw payload bytes**.
  - Slab memory backing an in-flight `uv_write()` MUST remain pinned (and counted in `slab_bytes_in_use` and active frames for HWM/LWM) until the `uv_write_cb` completes.

## Witness Config Schema

Witness files submitted for claim verification contain `key=value` lines (blank lines and `#` comments ignored):

- `lanes`: integer `1..4` (default `1`)
- `stall_ms`: integer `0..5000` (default `0`)
- `payload_len`: integer `0..65536` (default `4096`)
- `bursts`: integer `1..512` (default `1`)
- `seed`: uint32 (default `1`)
- `pause_hwm`: `0` or `1` (default `0`)
- `partial_tail`: `0` or `1` (default `0`)

Per-witness sandbox caps enforced by the isolated producer staging harness:

- `(int64_t)lanes * bursts * payload_len <= 196608` (`192 KB` simulated payload cap)
- `(int64_t)bursts * stall_ms <= 600` (`600 ms` total simulated stall cap)

If a witness config exceeds either cap, the harness aborts simulation early and returns:
`{"claim_id":"<id>","disproved":false,"evidence":"witness_exceeded_sandbox_cap:max_bytes=196608,max_stall_budget_ms=600"}`
(exit `0`, consuming 1 witness check).
