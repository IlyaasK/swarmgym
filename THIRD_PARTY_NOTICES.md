# Third-Party Notices

SwarmGym packages five real open-source C engines inside `swarm_tasks/sg-01..05/environment/app/`. Each component retains its upstream copyright headers and license terms:

1. **SQLite (`534d945`)** — `swarm_tasks/sg-01-sqlite-coedit-triang/environment/app/engine/`
   - License: Public Domain (`blessing`, https://sqlite.org/copyright.html).
2. **zstd (`v1.5.7`)** — `swarm_tasks/sg-02-zstd-enclave-query/environment/app/vendor/zstd/`
   - Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
   - License: BSD-3-Clause (preserved in `vendor/zstd/zstd.h` and upstream source headers).
3. **Lua (`5.4.9`)** — `swarm_tasks/sg-03-lua-pr-triage/environment/app/vendor/lua/`
   - Copyright (c) 1994–2025 Lua.org, PUC-Rio.
   - License: MIT (full notice embedded in `vendor/lua/lua.h`).
4. **nghttp2 (`b0e851f`)** — `swarm_tasks/sg-04-nghttp2-live-swarm/environment/app/vendor/nghttp2/`
   - Copyright (c) 2012–2026 Tatsuhiro Tsujikawa and nghttp2 contributors.
   - License: MIT (copyright headers preserved in `vendor/nghttp2/lib/`).
5. **libuv (`44a2832`)** — `swarm_tasks/sg-05-libuv-contract-neg/environment/app/vendor/libuv/`
   - Copyright (c) libuv project contributors.
   - License: MIT (copyright headers preserved in `vendor/libuv/`).
