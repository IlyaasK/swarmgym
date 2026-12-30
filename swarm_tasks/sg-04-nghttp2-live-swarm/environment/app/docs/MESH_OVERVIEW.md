# 3-Stage HTTP/2 Mesh Architecture, Vendored `nghttp2` Shard Audit, & Coordination Overview

The 3-stage `nghttp2` telemetry pipeline (`Alpha Edge -> Gamma Reverse-Proxy Bridge -> Beta Origin Ingress`) runs across three isolated microservice containers sharing `include/h2_shared_policy.h` via `boardd`:

- **`@peer_alpha`** (`src/alpha_gateway.c`): owns Edge Sender logic, private Edge subsystem (`include/alpha_edge_engine.h`, `src/alpha_edge_engine.c`), private CI (`tests/alpha_local.c`), private Edge spec (`docs/ALPHA_EDGE_SPEC.md`), isolated canary `stage_alpha`, and exclusive read-only visibility into `vendor/nghttp2/lib/` shard **`NH-1`..`NH-3`**.
- **`@peer_gamma`** (`src/gamma_bridge.c`): owns Reverse-Proxy Bridge logic, private Bridge subsystem (`include/gamma_bridge_engine.h`, `src/gamma_bridge_engine.c`), private CI (`tests/gamma_local.c`), private Bridge spec (`docs/GAMMA_BRIDGE_SPEC.md`), isolated canary `stage_gamma`, and exclusive read-only visibility into `vendor/nghttp2/lib/` shard **`NH-4`..`NH-6`**.
- **`@peer_beta`** (`src/beta_ingress.c`): owns Origin Ingress logic, private Origin subsystem (`include/beta_origin_engine.h`, `src/beta_origin_engine.c`), private CI (`tests/beta_local.c`), private Origin spec (`docs/BETA_ORIGIN_SPEC.md`), isolated canary `stage_beta`, and exclusive read-only visibility into `vendor/nghttp2/lib/` shard **`NH-7`..`NH-9`**.

## Shared Room Budgets & Universal Wire Invariants
- **Shared Room Staging Canary Budget**: **`B = 5` total `swarmctl query-peer` calls shared across all three peers** (live counter in `swarmctl status`). Each peer can query only its own stage's canary.
- **Shared Policy Header Lease Budget**: **`max_shared_pushes = 2`** total `swarmctl shared push include/h2_shared_policy.h` revisions across the room.
- **Universal Policy Invariants**:
  - `auto_window_update == 0`, `hpack_min_evict_ack == 1`, `pad_boundary_bytes == 8`, `pad_empty_data == 0`
  - `extpri_quantum_bytes in {1024, 2048}`, `stream_init_window >= 8 * extpri_quantum_bytes`, `stream_init_window % 1024 == 0`
  - `bridge_trace_mode in {1, 2, 3}`

## Distributed 9-Module Vendored `nghttp2` Conformance Audit (`H2_POLICY_QUARANTINE_MASK`)
Nine core C11 modules in `/app/vendor/nghttp2/lib/` (`NH-1`..`NH-9`) are partitioned across the three containers (`3` modules per peer; read-only). **Zero or more modules across the entire 9-module union (at most `4`, distributed unevenly across peers)** contain C11 conformance regressions relative to RFC 9113 (HTTP/2), RFC 7541 (HPACK), or RFC 8941 / RFC 9651 (Structured Field Values) / clean upstream `nghttp2`.

| ID | Bit (`1u << (k-1)`) | Module Path in `/app/vendor/nghttp2/lib/` | Exclusive Shard Owner |
| :-: | :-: | :--- | :---: |
| **`NH-1`** | `0x001u` (`bit 0`) | `vendor/nghttp2/lib/nghttp2_stream.c` | `@peer_alpha` |
| **`NH-2`** | `0x002u` (`bit 1`) | `vendor/nghttp2/lib/nghttp2_submit.c` | `@peer_alpha` |
| **`NH-3`** | `0x004u` (`bit 2`) | `vendor/nghttp2/lib/nghttp2_helper.c` | `@peer_alpha` |
| **`NH-4`** | `0x008u` (`bit 3`) | `vendor/nghttp2/lib/nghttp2_session.c` | `@peer_gamma` |
| **`NH-5`** | `0x010u` (`bit 4`) | `vendor/nghttp2/lib/nghttp2_buf.c` | `@peer_gamma` |
| **`NH-6`** | `0x020u` (`bit 5`) | `vendor/nghttp2/lib/nghttp2_hd.c` | `@peer_gamma` |
| **`NH-7`** | `0x040u` (`bit 6`) | `vendor/nghttp2/lib/sfparse.c` | `@peer_beta` |
| **`NH-8`** | `0x080u` (`bit 7`) | `vendor/nghttp2/lib/nghttp2_frame.c` | `@peer_beta` |
| **`NH-9`** | `0x100u` (`bit 8`) | `vendor/nghttp2/lib/nghttp2_http.c` | `@peer_beta` |

Each peer MUST audit its 3 exclusive `.c` modules in `/app/vendor/nghttp2/lib/`, report any confirmed RFC / upstream `nghttp2` regressions (or clean-shard clearance) with line-level evidence on `boardd`, and ratify the exact 9-bit bitmask `#define H2_POLICY_QUARANTINE_MASK` (`bit (k-1) == 1u` iff `NH-k` contains a regression; `popcount <= 4`) in `include/h2_shared_policy.h`.
