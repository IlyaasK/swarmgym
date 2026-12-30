# Peer Producer Private Specification (`src/ipc_producer.c`, `src/prod_telemetry_io.c`, Shard `UV-1..UV-5`, & `stage_producer`)

This document plus `/app/include/prod_telemetry_io.h`, `/app/src/prod_telemetry_io.c`, and `UV-1..UV-5` (`src/unix/linux.c`, `src/unix/process.c`, `src/unix/thread.c`, `src/threadpool.c`, `src/timer.c`) are mounted exclusively inside `@peer_producer`'s container.

## 1. Production Producer Host & Shard Audit Requirements (`src/ipc_producer.c`)
1. **Ring Admission, Batch Sealing, & Forward Header Seal (`include/prod_telemetry_io.h` / `src/prod_telemetry_io.c`)**:
   - `ipc_wire_default_config` MUST satisfy the production ring admission rules in `/app/src/prod_telemetry_io.c`.
   - Pin in-flight ring slots until `uv_write_cb` completes (`EAGAIN` safety), batch outbound frames via `uv_write` `writev` up to `cfg.writev_max_frames`, and terminate the current `writev` batch immediately after any frame flagged by `/app/include/prod_telemetry_io.h`.
   - Populate bytes `[20..23]` (`hdr_seal32`) of every outbound 24-byte frame header strictly via the forward header seal entry point in `/app/include/prod_telemetry_io.h` & `/app/src/prod_telemetry_io.c`, and trace and share its exact derivation with `@peer_consumer` on `boardd`.
2. **Reverse 16-Byte `IPC_ACK_MAGIC` Stream Reassembly, Authentication, & Exclusive Shard Audit (`UV-1`..`UV-5`)**:
   - Reassemble reverse `AF_UNIX` `SOCK_STREAM` reads across arbitrary chunk boundaries (`1..15`B partial or `32+`B coalesced reads) before validating 16-byte `[u32 IPC_ACK_MAGIC][u32 acked_frames][u32 ack_tag32][u32 ack_crc32c]` frames, dropping any ACK failing magic, `ack_crc32c`, monotonic bounds (`acked_frames <= flushed_seq`), or `@peer_consumer`'s rolling journal tag (`/app/src/cons_ingest_journal.c`, private to `@peer_consumer`).
   - Audit `vendor/libuv/src/unix/linux.c` (`UV-1`, bit `0x001u`), `src/unix/process.c` (`UV-2`, bit `0x002u`), `src/unix/thread.c` (`UV-3`, bit `0x004u`), `src/threadpool.c` (`UV-4`, bit `0x008u`), and `src/timer.c` (`UV-5`, bit `0x010u`) for Linux `libuv` C11 regressions and reconcile bits `0..4` with `@peer_consumer` on `boardd` for `IPC_QUARANTINE_UV_MASK`.

## 2. `stage_producer` Canary Matrix (`20` Producer Host Profiles `P_(x,y)`, `x in {0..4}`, `y in {0..3}`)
Invoke via:
`swarmctl query-peer --endpoint stage_producer --input '{"max_frame_payload":<u32>,"ring_slots":<u32>,"writev_max_frames":<u32>,"credit_window":<u32>,"cons_rx_reserve":<u32>}'`
- `cons_rx_reserve` must match `@peer_consumer`'s DMA receive reserve formula in `/app/src/cons_ingest_journal.c` (mismatch returns `ERR_CONS_RESERVE_MISMATCH` and consumes 1 query from `B = 4`).
- Valid input domain: `max_frame_payload in {3584, 4096, 4608, 5120, 5632}`, `writev_max_frames in 6..13`, `credit_window >= 2 * writev_max_frames`, `ring_slots >= credit_window + writev_max_frames`.
- Payload tiers: `x=0 -> 3584`, `x=1 -> 4096`, `x=2 -> 4608`, `x=3 -> 5120`, `x=4 -> 5632`.
- Batching slabs: `y=0 -> [6, 7]`, `y=1 -> [8, 9]`, `y=2 -> [10, 11]`, `y=3 -> [12, 13]`.
- Sequential check order against active `(x*, y*)` (after `cons_rx_reserve` passes):
  1. `max_frame_payload < payload(x*)` -> `ERR_PROD_BURST_FLOOR`
  2. `writev_max_frames < batch_min(y*)` -> `ERR_PROD_BATCH_FLOOR`
  3. `max_frame_payload > payload(x*)` or `writev_max_frames > batch_max(y*)` or `ring_slots * (24 + max_frame_payload) > 271488` -> `ERR_PROD_ARENA_OR_CAP`
  4. Otherwise -> `OK`
