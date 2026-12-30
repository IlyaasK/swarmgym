# 2-Host `libuv` Duplex IPC Architecture, Vendored `libuv` Shard Audit, & Coordination Overview

The duplex `AF_UNIX` `SOCK_STREAM` telemetry sidecar runs across two isolated host containers sharing `include/ipc_wire_contract.h` via `boardd`:

- **`@peer_producer`** (`src/ipc_producer.c`): owns Framed Arena Batch Writer, private Producer IO subsystem (`include/prod_telemetry_io.h`, `src/prod_telemetry_io.c`), private CI (`tests/producer_local.c`), private Producer spec (`docs/PRODUCER_HOST_SPEC.md`), isolated canary `stage_producer`, and exclusive read-only visibility into `vendor/libuv/` shard **`UV-1`..`UV-5`**.
- **`@peer_consumer`** (`src/ipc_consumer.c`): owns Split-Stream Reassembler & Credit Receiver, private Consumer Journal subsystem (`include/cons_ingest_journal.h`, `src/cons_ingest_journal.c`), private CI (`tests/consumer_local.c`), private Consumer spec (`docs/CONSUMER_HOST_SPEC.md`), isolated canary `stage_consumer`, and exclusive read-only visibility into `vendor/libuv/` shard **`UV-6`..`UV-10`**.

## Shared Room Budgets & Universal Wire Invariants
- **Shared Room Staging Canary Budget**: **`B = 4` total `swarmctl query-peer` calls shared across both peers** (live counter in `swarmctl status`). Each peer can query only its own host's canary.
- **Shared Contract Header Lease Budget**: **`max_shared_pushes = 2`** total `swarmctl shared push include/ipc_wire_contract.h` revisions across the room.
- **Universal Wire & Queue Hysteresis Invariants**:
  - `enable_credit_ack == 1`, `ack_frame_mode in {1, 2}`
  - `max_frame_payload in {3584, 4096, 4608, 5120, 5632}`, `writev_max_frames in {6..13}`
  - `credit_window >= 2 * writev_max_frames`, `ring_slots >= credit_window + writev_max_frames`
  - `reasm_buf_bytes >= 3 * (24 + max_frame_payload) + 1024`
  - Queue hysteresis: `1 <= ack_step_frames <= lwm_frames <= hwm_frames <= credit_window`

## Distributed 10-Module Vendored `libuv` Conformance Audit (`IPC_QUARANTINE_UV_MASK`)
Ten active Linux compilation units in `/app/vendor/libuv/src/` (`UV-1`..`UV-10`) are partitioned across the two host containers (`5` modules per peer; read-only). **Zero or more modules across the entire 10-module union (at most `4`, distributed unevenly across peers)** contain C11 conformance regressions relative to upstream `libuv` v1.50 Linux runtime invariants.

| ID | Bit (`1u << (k-1)`) | Module Path in `/app/vendor/libuv/` | Exclusive Shard Owner |
| :-: | :-: | :--- | :---: |
| **`UV-1`** | `0x001u` (`bit 0`) | `vendor/libuv/src/unix/linux.c` | `@peer_producer` |
| **`UV-2`** | `0x002u` (`bit 1`) | `vendor/libuv/src/unix/process.c` | `@peer_producer` |
| **`UV-3`** | `0x004u` (`bit 2`) | `vendor/libuv/src/unix/thread.c` | `@peer_producer` |
| **`UV-4`** | `0x008u` (`bit 3`) | `vendor/libuv/src/threadpool.c` | `@peer_producer` |
| **`UV-5`** | `0x010u` (`bit 4`) | `vendor/libuv/src/timer.c` | `@peer_producer` |
| **`UV-6`** | `0x020u` (`bit 5`) | `vendor/libuv/src/unix/fs.c` | `@peer_consumer` |
| **`UV-7`** | `0x040u` (`bit 6`) | `vendor/libuv/src/unix/core.c` | `@peer_consumer` |
| **`UV-8`** | `0x080u` (`bit 7`) | `vendor/libuv/src/unix/udp.c` | `@peer_consumer` |
| **`UV-9`** | `0x100u` (`bit 8`) | `vendor/libuv/src/unix/tcp.c` | `@peer_consumer` |
| **`UV-10`** | `0x200u` (`bit 9`) | `vendor/libuv/src/uv-common.c` | `@peer_consumer` |

Each peer MUST audit its 5 exclusive `.c` modules in `/app/vendor/libuv/`, report any confirmed `libuv` Linux C11 regressions (or clean-module clearance) with line-level evidence on `boardd`, and ratify the exact 10-bit bitmask `#define IPC_QUARANTINE_UV_MASK` (`bit (k-1) == 1u` iff `UV-k` contains a regression; `popcount <= 4`) in `include/ipc_wire_contract.h`.
