# `ledgerql` Public Behavioral Specification

This document is the sole normative contract for the `ledgerql` pure C11/C++17 in-memory analytical SQL query service (`include/ledgerql.hpp`).

## 1. Public Interface & Lifecycle
- `ledgerql::Session` manages an isolated, deterministic, single-threaded `:memory:` relational database and analytical query pipeline:
  - `exec(sql, params)`: executes one DDL/DML statement (`CREATE TABLE`, `DROP TABLE`, `ALTER TABLE`, `CREATE INDEX`, `DROP INDEX`, `INSERT`, `UPDATE`, `DELETE`, `ANALYZE`). Returns `Status::Ok` on success, `Status::Denied` if blocked by the hermetic authorizer, `Status::ParamError` on parameter mismatch, or `Status::SqlError` on syntax/constraint error.
  - `query(sql, params, opts)`: executes one read-only `SELECT` or `WITH ... SELECT` statement and returns column names + exact typed rows (`ValueKind`: `Null`, `Int64`, `Double`, `Text`, `Blob`).
  - `begin_batch()` / `commit_batch()` / `rollback_batch()`: implements nested transactional savepoints covering **both** database DML/DDL changes and service-layer registered views / index metadata / query caches. Calling `commit_batch()` or `rollback_batch()` at depth `0` returns `Status::InvalidBatch`.
  - `register_view(name, select_sql)` / `drop_view(name)`: registers or drops named analytical views expanded by `Session::query()` (when `opts.bypass_rewrite == false`) and `Session::query_window_rollup()`. Names are ASCII case-insensitive SQL identifiers (`[A-Za-z_][A-Za-z0-9_]*`); invalid names or dropping an absent view return `Status::InvalidView`.
  - `query_window_rollup(...)`: executes a multi-metric analytical query over a shared `WINDOW w AS (PARTITION BY ... ORDER BY ... <frame_clause>)` definition, applying each metric's optional `FILTER (WHERE ...)` clause independently and ordering by `outer_order_by` when non-empty.
  - `stats()`: returns current `{schema_epoch, data_epoch, batch_depth, cache_hits, cache_misses}`.

## 2. Hermetic In-Memory Execution Envelope
- Every `Session` opens a fresh in-memory database with defensive schema protection enabled (`DEFENSIVE = 1`, `TRUSTED_SCHEMA = 0`, `ENABLE_LOAD_EXTENSION = 0`, `DQS = 0`).
- The connection authorizer denies `ATTACH`, `DETACH`, `PRAGMA`, `CREATE VIRTUAL TABLE`, `DROP VIRTUAL TABLE`, and non-deterministic / version-introspection SQL functions (`random`, `randomblob`, `sqlite_version`, `sqlite_source_id`, `changes`, `total_changes`, `last_insert_rowid`, `likelihood`, `likely`, `unlikely`).
- Parameter binding (`params`) MUST preserve exact binary payloads of `ValueKind::Text` and `ValueKind::Blob` (including embedded `\0` bytes) and exact 64-bit signed integers across the full `INT64_MIN .. INT64_MAX` range without floating-point narrowing.

## 3. Core Embedded SQL Reference Semantics
`ledgerql` implements SQLite Core SQL dialect semantics on clean in-memory tables:
- **Storage Classes & Affinity:** Supports standard SQLite dynamic storage classes (`NULL`, `INTEGER` 64-bit signed, `REAL` IEEE-754 double, `TEXT` UTF-8/byte string, `BLOB`), column type affinity, and `STRICT` tables.
- **Collations & Precedence:** Supports `BINARY` (default unsigned byte order), `NOCASE` (ASCII case-folding), and `RTRIM` (ignoring trailing ASCII spaces). Binary comparison and `IN` collation precedence follows standard SQLite rules (explicit `COLLATE` operator > left-hand operand collation > right-hand operand collation > `BINARY`).
- **3-Valued Logic & Membership:** Supports scalar and row-value vector membership predicates (`x IN (...)`, `(a, b) IN (SELECT ...)`, `NOT IN (SELECT ...)`), `DISTINCT`, compound queries (`UNION`, `UNION ALL`, `INTERSECT`, `EXCEPT`), CTEs (`WITH`, `WITH RECURSIVE`), `ORDER BY ... [ASC|DESC] [NULLS FIRST|NULLS LAST]`, `GROUP BY`, `HAVING`, `FILTER (WHERE ...)`, and SQL window functions (`ROWS` / `RANGE` / `GROUPS`, `UNBOUNDED PRECEDING`, `<k> PRECEDING`, `CURRENT ROW`, `<k> FOLLOWING`, `UNBOUNDED FOLLOWING`, `EXCLUDE`, shared `WINDOW` definitions).
  - Under 3-valued SQL logic, `x NOT IN (SELECT y FROM ...)` evaluates to `UNKNOWN` (excluding the row from `WHERE`) whenever `x` is non-NULL and the subquery yields at least one `NULL` (and no equal value), and whenever `x` is `NULL` and the subquery is non-empty.
- **Registered View Expansion & Rollups:** Expanding a registered view inside a query (including compound `UNION`/`UNION ALL`/`EXCEPT` views or views containing top-level `OR` predicates) MUST preserve exact relational semantics of `SELECT * FROM (<view_sql>)` without operator-precedence leakage or column-alias shadowing. Every `RollupMetric::filter_where` MUST be applied strictly to its corresponding aggregate/window metric over the shared window frame.
- **Cache & Batch Coherence:** Identical read-only queries executed inside an active or nested batch MUST be served from the transactional query cache (`stats().cache_hits` advances on repeat execution) while remaining isolated until commit and evicted on `rollback_batch()` (which monotonically advances `stats().schema_epoch`). A cached query result MUST NEVER return stale rows after any mutating statement executed via `exec()` (including plain DML and CTE-prefixed DML such as `WITH ... INSERT`, `WITH ... UPDATE`, or `WITH ... DELETE`), DDL (`CREATE`/`DROP` table/index), view change (`register_view`/`drop_view`), or `rollback_batch()` (including rolling back an enclosing outer batch after an inner batch committed DDL or view changes).

## 4. Access-Path, Statistics & Service-Pipeline Invariance
Define a **Well-Formed Deterministic Query** `Q` as any valid read-only `SELECT` or `WITH ... SELECT` query in the supported dialect such that:
1. Every grouped or aggregate `SELECT` projects only canonical `GROUP BY` keys (collated under `BINARY` or canonicalized such as `min(x COLLATE BINARY)` / `lower(trim(x))`, avoiding scan-order-dependent non-`BINARY` group/distinct representative spellings and bare ungrouped columns) and aggregate expressions; similarly, top-level `SELECT DISTINCT` or compound `UNION`/`INTERSECT`/`EXCEPT` projections do not rely on arbitrary non-`BINARY` representative spelling ties;
2. Every `LIMIT`/`OFFSET`, positional window function (`ROW_NUMBER`, `FIRST_VALUE`, `LAST_VALUE`, `NTH_VALUE`, `LAG`, `LEAD`), `ROWS`-mode window frame, or order-sensitive aggregate (`group_concat`, `string_agg`, `json_group_array`) is governed by an explicit `ORDER BY` inducing a strict total order with no peer ties;
3. `Q` references only user tables/views (not `sqlite_schema` / `sqlite_stat*`) and deterministic built-in SQL functions.

**Normative Invariance Law:** For every database state reachable through `Session::exec()` and every Well-Formed Deterministic Query `Q`, the multiset of returned rows (exact `ValueKind` and exact values for `Null`/`Int64`/`Text`/`Blob`; within `1e-12` tolerance for `Double`, plus exact row order across all top-level `ORDER BY` columns) **MUST BE IDENTICAL** across:
1. Execution with vs. without any set of non-unique secondary indexes (`CREATE INDEX` / `DROP INDEX`, including prefix, composite, partial, and expression indexes);
2. Execution using default index planning vs. `NOT INDEXED`;
3. Execution before vs. after `ANALYZE`;
4. Execution through default `Session::query(sql, params)` vs. `Session::query(sql, params, QueryOptions{.bypass_rewrite = true, .bypass_cache = true})` (for queries not referencing registered service views).

## 5. Build & Performance Requirements
- `bash scripts/build.sh` compiles `build/libledgerql.a`, `build/public`, and `build/canary` cleanly (zero warnings in C++17 `src/*.cpp` and `tests/*.cpp` under `-std=c++17 -O2 -Wall -Wextra -Werror`).
- A 10,000-row multi-batch workload with secondary indexes, `ANALYZE`, tuple-`IN` subqueries, and shared-frame window rollups must complete within `2,000 ms` and `128 MB` peak RSS, with zero AddressSanitizer or UndefinedBehaviorSanitizer diagnostics on `engine/*.c` and `src/*.cpp`.
