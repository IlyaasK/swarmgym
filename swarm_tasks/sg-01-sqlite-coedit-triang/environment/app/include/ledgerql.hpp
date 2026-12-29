#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ledgerql {

enum class ValueKind : std::uint8_t {
    Null = 0,
    Int64 = 1,
    Double = 2,
    Text = 3,
    Blob = 4,
};

struct Value {
    ValueKind kind = ValueKind::Null;
    std::int64_t i64 = 0;
    double f64 = 0.0;
    std::string bytes = {}; // Exact byte payload for Text (may contain '\0') and Blob

    static Value make_null() { return Value{}; }
    static Value make_int(std::int64_t v) {
        Value x;
        x.kind = ValueKind::Int64;
        x.i64 = v;
        return x;
    }
    static Value make_double(double v) {
        Value x;
        x.kind = ValueKind::Double;
        x.f64 = v;
        return x;
    }
    static Value make_text(std::string v) {
        Value x;
        x.kind = ValueKind::Text;
        x.bytes = std::move(v);
        return x;
    }
    static Value make_blob(std::string v) {
        Value x;
        x.kind = ValueKind::Blob;
        x.bytes = std::move(v);
        return x;
    }

    bool operator==(const Value& o) const {
        if (kind != o.kind) return false;
        switch (kind) {
            case ValueKind::Null: return true;
            case ValueKind::Int64: return i64 == o.i64;
            case ValueKind::Double: return f64 == o.f64;
            case ValueKind::Text:
            case ValueKind::Blob: return bytes == o.bytes;
        }
        return false;
    }
    bool operator!=(const Value& o) const { return !(*this == o); }
};

using Row = std::vector<Value>;

enum class Status : std::uint8_t {
    Ok = 0,
    SqlError = 1,
    Denied = 2,
    InvalidBatch = 3,
    InvalidView = 4,
    ParamError = 5,
};

struct ExecResult {
    Status status = Status::Ok;
    std::string error = {};
};

struct QueryOptions {
    bool bypass_rewrite = false; // Skip service-layer query rewrites and view expansion
    bool bypass_cache = false;   // Skip prepared-statement / result caching
};

struct QueryResult {
    Status status = Status::Ok;
    std::string error = {};
    std::vector<std::string> columns = {};
    std::vector<Row> rows = {};
};

struct SessionStats {
    std::uint64_t schema_epoch = 0;
    std::uint64_t data_epoch = 0;
    std::uint32_t batch_depth = 0;
    std::uint64_t cache_hits = 0;
    std::uint64_t cache_misses = 0;
};

class SessionImpl;

class Session {
public:
    Session();
    ~Session();
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    Session(Session&&) noexcept;
    Session& operator=(Session&&) noexcept;

    // Execute DDL/DML statement (CREATE/DROP TABLE/INDEX, INSERT/UPDATE/DELETE, ANALYZE).
    ExecResult exec(const std::string& sql, const std::vector<Value>& params = {});

    // Execute a read-only SELECT / WITH ... SELECT query with positional parameters (?1..?N or ?).
    QueryResult query(const std::string& sql,
                      const std::vector<Value>& params = {},
                      const QueryOptions& opts = {});

    // Nested transactional batch savepoints (transactional across both DML and DDL/views).
    ExecResult begin_batch();
    ExecResult commit_batch();
    ExecResult rollback_batch();

    // Register / drop named analytical views expanded by the service router.
    ExecResult register_view(const std::string& name, const std::string& select_sql);
    ExecResult drop_view(const std::string& name);

    // Register a multi-metric windowed rollup query over a named window frame.
    // metrics: vector of (expr_sql, optional filter_where_sql, output_alias).
    struct RollupMetric {
        std::string agg_expr;         // e.g. "SUM(amount)" or "COUNT(*)"
        std::string filter_where;     // optional boolean SQL predicate (empty => no FILTER)
        std::string alias;            // output column alias
    };
    QueryResult query_window_rollup(const std::string& source_table_or_view,
                                    const std::vector<std::string>& select_cols,
                                    const std::string& partition_by,
                                    const std::string& order_by,
                                    const std::string& frame_clause,
                                    const std::vector<RollupMetric>& metrics,
                                    const std::string& outer_order_by = {},
                                    const QueryOptions& opts = {});

    SessionStats stats() const;

private:
    SessionImpl* impl_ = nullptr;
};

} // namespace ledgerql
