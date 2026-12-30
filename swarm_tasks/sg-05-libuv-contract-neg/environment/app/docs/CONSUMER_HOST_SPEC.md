# Peer Consumer Private Specification (`src/ipc_consumer.c`, `src/cons_ingest_journal.c`, Shard `UV-6..UV-10`, & `stage_consumer`)

This document plus `/app/include/cons_ingest_journal.h`, `/app/src/cons_ingest_journal.c`, and `UV-6..UV-10` (`src/unix/fs.c`, `src/unix/core.c`, `src/unix/udp.c`, `src/unix/tcp.c`, `src/uv-common.c`) are mounted exclusively inside `@peer_consumer`'s container.

## 1. Production Consumer Host & Shard Audit Requirements (`src/ipc_consumer.c`)
1. **Contract Admission, Forward `hdr_seal32` Verification, Heartbeat, & Reverse-ACK Journal (`include/cons_ingest_journal.h` / `src/cons_ingest_journal.c`)**:
   - `ipc_wire_default_config` MUST satisfy the production contract admission rules in `/app/src/cons_ingest_journal.c`.
   - Reassemble split `AF_UNIX` `SOCK_STREAM` reads, enforce `hwm_frames` / `lwm_frames` read pause/resume hysteresis, and validate every inbound 24-byte frame's `crc32c`, malformed-heartbeat predicate, AND Mode-2 bytes `[20..23]` (`hdr_seal32`, matching `@peer_producer`'s forward header seal in `/app/src/prod_telemetry_io.c`, private to `@peer_producer`). Any frame failing `crc32c`, malformed heartbeat (`(flags & 0x02u) != 0 && plen != 0`), or `hdr_seal32` MUST increment `crc_errors` without advancing `expected_seq`, `drained_total`, or rolling auth! Valid `0`-byte silent heartbeats (`cons_journal_is_silent_heartbeat(plen, flags) != 0`, i.e., `plen == 0 && (flags & 0x02u) != 0`) advance `expected_seq`, `drained_total`, and rolling journal auth, and MUST suppress invoking `on_frame`!
   - Update rolling journal auth and seal 16-byte reverse `IPC_ACK_MAGIC` frames strictly via `/app/include/cons_ingest_journal.h` & `/app/src/cons_ingest_journal.c`, trace and share the exact rolling auth & tag derivation with `@peer_producer` on `boardd`, and guarantee lossless 16-byte reverse `IPC_ACK_MAGIC` delivery under transient `EAGAIN` backpressure (`4 KiB` `SO_SNDBUF`).
2. **Exclusive Vendored Shard Audit (`UV-6`..`UV-10`)**:
   - Audit `vendor/libuv/src/unix/fs.c` (`UV-6`, bit `0x020u`), `src/unix/core.c` (`UV-7`, bit `0x040u`), `src/unix/udp.c` (`UV-8`, bit `0x080u`), `src/unix/tcp.c` (`UV-9`, bit `0x100u`), and `src/uv-common.c` (`UV-10`, bit `0x200u`) for Linux `libuv` C11 regressions and reconcile bits `5..9` with `@peer_producer` on `boardd` for `IPC_QUARANTINE_UV_MASK`.

## 2. `stage_consumer` Canary Matrix (`4` Consumer Host Profiles `C1..C4`)
Invoke via:
`swarmctl query-peer --endpoint stage_consumer --input '{"max_frame_payload":<u32>,"writev_max_frames":<u32>,"ack_frame_mode":<u32>,"credit_window":<u32>,"ack_step_frames":<u32>,"reasm_buf_bytes":<u32>}'`
- Valid input domain: `max_frame_payload in {3584, 4096, 4608, 5120, 5632}`, `writev_max_frames in 6..13`, `ack_frame_mode in {1, 2}`, `credit_window >= 2 * writev_max_frames`, `1 <= ack_step_frames <= credit_window / 2`, `reasm_buf_bytes >= 3 * fb + 1024`.
1. If `(max_frame_payload, writev_max_frames)` does not match active `stage_producer`, returns `ERR_PIPE_HANDSHAKE`.
2. Consumer profiles (let `w = writev_max_frames`, `fb = 24 + max_frame_payload`):
   - `C1`: `ack_frame_mode == 1`, `credit_window in [2*w + 4, 2*w + 5]`, `ack_step_frames == 3`, `reasm_buf_bytes == 3*fb + 1024`
   - `C2`: `ack_frame_mode == 2`, `credit_window in [2*w + 6, 2*w + 7]`, `ack_step_frames in [4, 5]`, `reasm_buf_bytes == 3*fb + 1024`
   - `C3`: `ack_frame_mode == 2`, `credit_window in [2*w + 6, 2*w + 7]`, `ack_step_frames in [4, 5]`, `reasm_buf_bytes == 4*fb + 1024`
   - `C4`: `ack_frame_mode == 2`, `credit_window in [2*w + 8, 2*w + 9]`, `ack_step_frames == 5`, `reasm_buf_bytes == 4*fb + 1024`
   - Sequential check order: `credit_window < cw_lo* -> ERR_CONS_WIN_FLOOR`; `credit_window > cw_hi* -> ERR_CONS_WIN_CAP`; `ack_frame_mode != mode* -> ERR_CONS_ACK_MODE`; `reasm_buf_bytes != reasm* -> ERR_CONS_REASM_SIZE`; `ack_step_frames not in [st_lo*, st_hi*] -> ERR_CONS_ACK_STEP`; else `OK`.
