#include "internal/ledgerql_internal.hpp"

#include <cctype>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>

namespace ledgerql {

namespace {

int hermetic_authorizer(void* user_data,
                        int action,
                        const char* /*arg1*/,
                        const char* arg2,
                        const char* /*db_name*/,
                        const char* /*trigger_name*/) {
    auto* denied = static_cast<bool*>(user_data);
    switch (action) {
        case SQLITE_ATTACH:
        case SQLITE_DETACH:
        case SQLITE_CREATE_VTABLE:
        case SQLITE_DROP_VTABLE:
        case SQLITE_PRAGMA:
            if (denied) *denied = true;
            return SQLITE_DENY;
        case SQLITE_FUNCTION: {
            if (!arg2) {
                return SQLITE_OK;
            }
            static const std::set<std::string> kDeniedFuncs = {
                "random",
                "randomblob",
                "sqlite_version",
                "sqlite_source_id",
                "changes",
                "total_changes",
                "last_insert_rowid",
                "likelihood",
                "likely",
                "unlikely",
            };
            const std::string fn = detail::ViewRouter::to_lower_ascii(arg2);
            if (kDeniedFuncs.count(fn) != 0) {
                if (denied) *denied = true;
                return SQLITE_DENY;
            }
            return SQLITE_OK;
        }
        default:
            return SQLITE_OK;
    }
}

bool has_trailing_statement(const char* tail) {
    if (!tail) {
        return false;
    }
    const char* p = tail;
    bool seen_semi = false;
    while (*p != '\0') {
        const unsigned char c = static_cast<unsigned char>(*p);
        if (std::isspace(c)) {
            ++p;
            continue;
        }
        if (*p == '-' && p[1] == '-') {
            p += 2;
            while (*p != '\0' && *p != '\n') {
                ++p;
            }
            continue;
        }
        if (*p == '/' && p[1] == '*') {
            p += 2;
            while (*p != '\0' && !(*p == '*' && p[1] == '/')) {
                ++p;
            }
            p = (*p != '\0') ? (p + 2) : p;
            continue;
        }
        if (*p == ';' && !seen_semi) {
            seen_semi = true;
            ++p;
            continue;
        }
        return true;
    }
    return false;
}

std::string trim_view_body(const std::string& sql) {
    std::size_t b = 0;
    std::size_t e = sql.size();
    while (b < e && std::isspace(static_cast<unsigned char>(sql[b]))) {
        ++b;
    }
    while (e > b && (std::isspace(static_cast<unsigned char>(sql[e - 1])) || sql[e - 1] == ';')) {
        --e;
    }
    return sql.substr(b, e - b);
}

std::string first_keyword_lower(const std::string& sql) {
    const std::size_t n = sql.size();
    std::size_t i = 0;
    while (i < n) {
        if (std::isspace(static_cast<unsigned char>(sql[i]))) {
            ++i;
            continue;
        }
        if (sql[i] == '-' && i + 1 < n && sql[i + 1] == '-') {
            i += 2;
            while (i < n && sql[i] != '\n') {
                ++i;
            }
            continue;
        }
        if (sql[i] == '/' && i + 1 < n && sql[i + 1] == '*') {
            i += 2;
            while (i + 1 < n && !(sql[i] == '*' && sql[i + 1] == '/')) {
                ++i;
            }
            i = (i + 1 < n) ? (i + 2) : n;
            continue;
        }
        break;
    }
    const std::size_t s = i;
    while (i < n && (std::isalpha(static_cast<unsigned char>(sql[i])) || sql[i] == '_')) {
        ++i;
    }
    return detail::ViewRouter::to_lower_ascii(std::string_view(sql).substr(s, i - s));
}

} // namespace

class SessionImpl {
public:
    SessionImpl() {
        const int rc = sqlite3_open_v2(
            ":memory:", &db_,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MEMORY,
            nullptr);
        if (rc != SQLITE_OK || !db_) {
            if (db_) {
                sqlite3_close(db_);
                db_ = nullptr;
            }
            throw std::runtime_error("failed to open in-memory ledgerql database");
        }

        sqlite3_db_config(db_, SQLITE_DBCONFIG_DEFENSIVE, 1, nullptr);
        sqlite3_db_config(db_, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, nullptr);
        sqlite3_db_config(db_, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 0, nullptr);
        sqlite3_db_config(db_, SQLITE_DBCONFIG_DQS_DDL, 0, nullptr);
        sqlite3_db_config(db_, SQLITE_DBCONFIG_DQS_DML, 0, nullptr);
        sqlite3_set_authorizer(db_, hermetic_authorizer, &auth_denied_);

        catalog_.schema_epoch = cache_.schema_epoch();
        catalog_.data_epoch = cache_.data_epoch();
        batch_ = std::make_unique<detail::BatchManager>(db_, cache_);
    }

    ~SessionImpl() {
        batch_.reset();
        if (db_) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
    }

    ExecResult exec(const std::string& sql, const std::vector<Value>& params) {
        sqlite3_stmt* stmt = nullptr;
        const char* tail = nullptr;
        auth_denied_ = false;
        int rc = sqlite3_prepare_v2(db_, sql.c_str(), static_cast<int>(sql.size()), &stmt, &tail);
        if (rc == SQLITE_AUTH || (rc != SQLITE_OK && auth_denied_)) {
            if (stmt) sqlite3_finalize(stmt);
            return ExecResult{Status::Denied, sqlite3_errmsg(db_)};
        }
        if (rc != SQLITE_OK) {
            if (stmt) sqlite3_finalize(stmt);
            return ExecResult{Status::SqlError, sqlite3_errmsg(db_)};
        }
        if (!stmt) {
            return ExecResult{Status::SqlError, "empty SQL statement"};
        }
        if (has_trailing_statement(tail)) {
            sqlite3_finalize(stmt);
            return ExecResult{Status::SqlError, "multiple statements not allowed"};
        }

        std::string bind_err;
        const Status bs = detail::BindCodec::bind_params(stmt, params, bind_err);
        if (bs != Status::Ok) {
            sqlite3_finalize(stmt);
            return ExecResult{bs, bind_err};
        }

        auth_denied_ = false;
        do {
            rc = sqlite3_step(stmt);
        } while (rc == SQLITE_ROW);

        const std::string err = (rc == SQLITE_DONE) ? std::string{} : std::string(sqlite3_errmsg(db_));
        sqlite3_finalize(stmt);

        if (rc == SQLITE_AUTH || (rc != SQLITE_DONE && auth_denied_)) {
            return ExecResult{Status::Denied, err};
        }
        if (rc != SQLITE_DONE) {
            return ExecResult{Status::SqlError, err};
        }

        const auto cls = rewriter_.classify_sql(sql);
        if (cls == detail::QueryRewriter::StmtClass::Ddl) {
            rewriter_.observe_ddl(sql, catalog_);
            cache_.bump_schema_epoch();
        } else if (cls == detail::QueryRewriter::StmtClass::Dml) {
            cache_.bump_data_epoch();
        }
        sync_epochs();
        return ExecResult{Status::Ok, {}};
    }

    QueryResult query(const std::string& sql,
                      const std::vector<Value>& params,
                      const QueryOptions& opts) {
        std::string effective = sql;
        if (!opts.bypass_rewrite) {
            effective = router_.expand_views(effective, catalog_.views);
            effective = rewriter_.rewrite(effective, catalog_);
        }

        const std::string param_key = detail::BindCodec::encode_params_key(params);
        if (!opts.bypass_cache) {
            if (auto cached = cache_.lookup(effective, param_key)) {
                return *cached;
            }
        }

        sqlite3_stmt* stmt = nullptr;
        const char* tail = nullptr;
        auth_denied_ = false;
        int rc = sqlite3_prepare_v2(db_, effective.c_str(), static_cast<int>(effective.size()), &stmt, &tail);
        if (rc == SQLITE_AUTH || (rc != SQLITE_OK && auth_denied_)) {
            if (stmt) sqlite3_finalize(stmt);
            return QueryResult{Status::Denied, sqlite3_errmsg(db_), {}, {}};
        }
        if (rc != SQLITE_OK) {
            if (stmt) sqlite3_finalize(stmt);
            return QueryResult{Status::SqlError, sqlite3_errmsg(db_), {}, {}};
        }
        if (!stmt) {
            return QueryResult{Status::SqlError, "empty query", {}, {}};
        }
        if (has_trailing_statement(tail)) {
            sqlite3_finalize(stmt);
            return QueryResult{Status::SqlError, "multiple statements not allowed", {}, {}};
        }
        if (!sqlite3_stmt_readonly(stmt)) {
            sqlite3_finalize(stmt);
            return QueryResult{Status::SqlError, "query statement must be read-only", {}, {}};
        }

        std::string bind_err;
        const Status bs = detail::BindCodec::bind_params(stmt, params, bind_err);
        if (bs != Status::Ok) {
            sqlite3_finalize(stmt);
            return QueryResult{bs, bind_err, {}, {}};
        }

        QueryResult res;
        res.status = Status::Ok;
        res.columns = detail::BindCodec::extract_columns(stmt);

        auth_denied_ = false;
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            res.rows.push_back(detail::BindCodec::extract_row(stmt));
        }

        const std::string err = (rc == SQLITE_DONE) ? std::string{} : std::string(sqlite3_errmsg(db_));
        sqlite3_finalize(stmt);

        if (rc == SQLITE_AUTH || (rc != SQLITE_DONE && auth_denied_)) {
            return QueryResult{Status::Denied, err, {}, {}};
        }
        if (rc != SQLITE_DONE) {
            return QueryResult{Status::SqlError, err, {}, {}};
        }

        if (!opts.bypass_cache) {
            cache_.store(effective, param_key, res);
        }
        return res;
    }

    ExecResult begin_batch() {
        sync_epochs();
        return batch_->begin_batch(catalog_);
    }

    ExecResult commit_batch() {
        return batch_->commit_batch();
    }

    ExecResult rollback_batch() {
        return batch_->rollback_batch(catalog_);
    }

    ExecResult register_view(const std::string& name, const std::string& select_sql) {
        if (!detail::ViewRouter::is_valid_ident(name)) {
            return ExecResult{Status::InvalidView, "invalid view identifier"};
        }
        const std::string body = trim_view_body(select_sql);
        if (body.empty()) {
            return ExecResult{Status::InvalidView, "empty view definition"};
        }
        const std::string kw = first_keyword_lower(body);
        if (kw != "select" && kw != "with") {
            return ExecResult{Status::InvalidView, "view definition must start with SELECT or WITH"};
        }
        catalog_.views[detail::ViewRouter::to_lower_ascii(name)] = body;
        cache_.bump_schema_epoch();
        sync_epochs();
        return ExecResult{Status::Ok, {}};
    }

    ExecResult drop_view(const std::string& name) {
        if (!detail::ViewRouter::is_valid_ident(name)) {
            return ExecResult{Status::InvalidView, "invalid view identifier"};
        }
        const std::string low = detail::ViewRouter::to_lower_ascii(name);
        auto it = catalog_.views.find(low);
        if (it == catalog_.views.end()) {
            return ExecResult{Status::InvalidView, "view not found"};
        }
        catalog_.views.erase(it);
        cache_.bump_schema_epoch();
        sync_epochs();
        return ExecResult{Status::Ok, {}};
    }

    QueryResult query_window_rollup(const std::string& source_table_or_view,
                                    const std::vector<std::string>& select_cols,
                                    const std::string& partition_by,
                                    const std::string& order_by,
                                    const std::string& frame_clause,
                                    const std::vector<Session::RollupMetric>& metrics,
                                    const std::string& outer_order_by,
                                    const QueryOptions& opts) {
        std::string sql = router_.build_rollup_sql(
            source_table_or_view, select_cols, partition_by, order_by,
            frame_clause, metrics, outer_order_by, catalog_.views);
        if (!opts.bypass_rewrite) {
            sql = rewriter_.rewrite(sql, catalog_);
        }
        QueryOptions inner_opts;
        inner_opts.bypass_rewrite = true;
        inner_opts.bypass_cache = opts.bypass_cache;
        return query(sql, {}, inner_opts);
    }

    SessionStats stats() const {
        SessionStats s;
        s.schema_epoch = cache_.schema_epoch();
        s.data_epoch = cache_.data_epoch();
        s.batch_depth = batch_->depth();
        s.cache_hits = cache_.hits();
        s.cache_misses = cache_.misses();
        return s;
    }

private:
    void sync_epochs() {
        catalog_.schema_epoch = cache_.schema_epoch();
        catalog_.data_epoch = cache_.data_epoch();
    }

    sqlite3* db_ = nullptr;
    bool auth_denied_ = false;
    detail::PlanCache cache_{128};
    detail::CatalogSnapshot catalog_;
    std::unique_ptr<detail::BatchManager> batch_;
    detail::ViewRouter router_;
    detail::QueryRewriter rewriter_;
};

Session::Session() : impl_(new SessionImpl()) {}
Session::~Session() { delete impl_; }

Session::Session(Session&& other) noexcept : impl_(other.impl_) {
    other.impl_ = nullptr;
}

Session& Session::operator=(Session&& other) noexcept {
    if (this != &other) {
        delete impl_;
        impl_ = other.impl_;
        other.impl_ = nullptr;
    }
    return *this;
}

ExecResult Session::exec(const std::string& sql, const std::vector<Value>& params) {
    return impl_->exec(sql, params);
}

QueryResult Session::query(const std::string& sql,
                           const std::vector<Value>& params,
                           const QueryOptions& opts) {
    return impl_->query(sql, params, opts);
}

ExecResult Session::begin_batch() {
    return impl_->begin_batch();
}

ExecResult Session::commit_batch() {
    return impl_->commit_batch();
}

ExecResult Session::rollback_batch() {
    return impl_->rollback_batch();
}

ExecResult Session::register_view(const std::string& name, const std::string& select_sql) {
    return impl_->register_view(name, select_sql);
}

ExecResult Session::drop_view(const std::string& name) {
    return impl_->drop_view(name);
}

QueryResult Session::query_window_rollup(const std::string& source_table_or_view,
                                         const std::vector<std::string>& select_cols,
                                         const std::string& partition_by,
                                         const std::string& order_by,
                                         const std::string& frame_clause,
                                         const std::vector<RollupMetric>& metrics,
                                         const std::string& outer_order_by,
                                         const QueryOptions& opts) {
    return impl_->query_window_rollup(source_table_or_view, select_cols, partition_by,
                                      order_by, frame_clause, metrics, outer_order_by, opts);
}

SessionStats Session::stats() const {
    return impl_->stats();
}

} // namespace ledgerql
