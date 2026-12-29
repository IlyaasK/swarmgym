#pragma once

#include "ledgerql.hpp"

extern "C" {
#include "sqlite3.h"
}

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace ledgerql::detail {

// ============================================================================
// 1. Parameter Binding & Result Row Codec (src/bind_codec.cpp)
// ============================================================================
namespace BindCodec {
    Status bind_params(sqlite3_stmt* stmt, const std::vector<Value>& params, std::string& out_err);
    Row extract_row(sqlite3_stmt* stmt);
    std::vector<std::string> extract_columns(sqlite3_stmt* stmt);
    std::string encode_params_key(const std::vector<Value>& params);
}

// ============================================================================
// 2. Catalog & Prepared-Query Cache (src/plan_cache.cpp)
// ============================================================================
struct IndexedColumnRef {
    std::string table_lower;
    std::string col_lower;
    bool operator<(const IndexedColumnRef& o) const {
        if (table_lower != o.table_lower) return table_lower < o.table_lower;
        return col_lower < o.col_lower;
    }
};

struct CatalogSnapshot {
    std::map<std::string, std::string> views; // lowercase view name -> SELECT SQL
    std::map<std::string, std::vector<IndexedColumnRef>> indexes; // lowercase index name -> indexed cols
    std::uint64_t schema_epoch = 0;
    std::uint64_t data_epoch = 0;
};

struct CachedQueryEntry {
    std::uint64_t schema_epoch = 0;
    std::uint64_t data_epoch = 0;
    std::vector<std::string> columns;
    std::vector<Row> rows;
};

class PlanCache {
public:
    explicit PlanCache(std::size_t max_entries = 128);

    void bump_schema_epoch();
    void bump_data_epoch();
    void invalidate_all();

    std::uint64_t schema_epoch() const { return schema_epoch_; }
    std::uint64_t data_epoch() const { return data_epoch_; }
    std::uint64_t hits() const { return hits_; }
    std::uint64_t misses() const { return misses_; }

    void restore_epochs(std::uint64_t schema_ep, std::uint64_t data_ep, bool bump_after_restore);

    std::optional<QueryResult> lookup(const std::string& effective_sql,
                                      const std::string& param_key);
    void store(const std::string& effective_sql,
               const std::string& param_key,
               const QueryResult& res);

private:
    std::size_t max_entries_ = 128;
    std::uint64_t schema_epoch_ = 1;
    std::uint64_t data_epoch_ = 1;
    std::uint64_t hits_ = 0;
    std::uint64_t misses_ = 0;
    std::unordered_map<std::string, CachedQueryEntry> entries_;
};

// ============================================================================
// 3. Nested Savepoint Batch Manager (src/batch_tx.cpp)
// ============================================================================
struct BatchFrame {
    std::string sp_name;
    CatalogSnapshot saved_catalog;
};

class BatchManager {
public:
    BatchManager(sqlite3* db, PlanCache& cache);

    std::uint32_t depth() const { return static_cast<std::uint32_t>(frames_.size()); }

    ExecResult begin_batch(const CatalogSnapshot& current_catalog);
    ExecResult commit_batch();
    ExecResult rollback_batch(CatalogSnapshot& io_catalog);

private:
    sqlite3* db_ = nullptr;
    PlanCache& cache_;
    std::vector<BatchFrame> frames_;
    std::uint64_t next_sp_seq_ = 1;
};

// ============================================================================
// 4. Analytical View Router & Rollup Builder (src/view_router.cpp)
// ============================================================================
class ViewRouter {
public:
    static std::string to_lower_ascii(std::string_view s);
    static bool is_valid_ident(std::string_view s);

    // Expands any references to registered views inside sql safely as parenthesized derived tables.
    std::string expand_views(const std::string& sql,
                             const std::map<std::string, std::string>& views) const;

    // Builds the SQL statement for Session::query_window_rollup.
    std::string build_rollup_sql(const std::string& source_table_or_view,
                                 const std::vector<std::string>& select_cols,
                                 const std::string& partition_by,
                                 const std::string& order_by,
                                 const std::string& frame_clause,
                                 const std::vector<Session::RollupMetric>& metrics,
                                 const std::string& outer_order_by,
                                 const std::map<std::string, std::string>& views) const;
};

// ============================================================================
// 5. Service-Layer Query Rewriter & Index Catalog Tracker (src/query_rewrite.cpp)
// ============================================================================
class QueryRewriter {
public:
    // Parses CREATE INDEX / DROP INDEX / DROP TABLE DDL to maintain live index catalog metadata.
    void observe_ddl(const std::string& sql, CatalogSnapshot& io_catalog) const;

    // Checks whether the catalog currently tracks an index covering (table_lower, col_lower).
    bool has_index_on(const CatalogSnapshot& catalog,
                      const std::string& table_lower,
                      const std::string& col_lower) const;

    // Performs service-layer SQL rewrites when opts.bypass_rewrite == false.
    std::string rewrite(const std::string& sql, const CatalogSnapshot& catalog) const;

    // Classifies whether a SQL statement mutates schema (DDL), data (DML), or is read-only.
    enum class StmtClass : std::uint8_t { ReadOnly, Dml, Ddl };
    StmtClass classify_sql(const std::string& sql) const;
};

} // namespace ledgerql::detail
