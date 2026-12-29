#include "internal/ledgerql_internal.hpp"

#include <string>

namespace ledgerql::detail {

namespace {

bool exec_simple(sqlite3* db, const std::string& sql, std::string& out_err) {
    char* errmsg = nullptr;
    const int rc = sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &errmsg);
    if (rc != SQLITE_OK) {
        out_err = errmsg ? errmsg : sqlite3_errmsg(db);
        if (errmsg) {
            sqlite3_free(errmsg);
        }
        return false;
    }
    if (errmsg) {
        sqlite3_free(errmsg);
    }
    return true;
}

} // namespace

BatchManager::BatchManager(sqlite3* db, PlanCache& cache) : db_(db), cache_(cache) {}

ExecResult BatchManager::begin_batch(const CatalogSnapshot& current_catalog) {
    const std::string sp_name = "lql_sp_" + std::to_string(next_sp_seq_++);
    std::string err;
    if (!exec_simple(db_, "SAVEPOINT " + sp_name, err)) {
        return ExecResult{Status::SqlError, err};
    }
    frames_.push_back(BatchFrame{sp_name, current_catalog});
    return ExecResult{Status::Ok, {}};
}

ExecResult BatchManager::commit_batch() {
    if (frames_.empty()) {
        return ExecResult{Status::InvalidBatch, "no active batch to commit"};
    }
    const std::string sp_name = frames_.back().sp_name;
    std::string err;
    if (!exec_simple(db_, "RELEASE SAVEPOINT " + sp_name, err)) {
        return ExecResult{Status::SqlError, err};
    }
    frames_.pop_back();
    return ExecResult{Status::Ok, {}};
}

ExecResult BatchManager::rollback_batch(CatalogSnapshot& io_catalog) {
    if (frames_.empty()) {
        return ExecResult{Status::InvalidBatch, "no active batch to rollback"};
    }
    BatchFrame frame = std::move(frames_.back());
    std::string err;
    if (!exec_simple(db_, "ROLLBACK TO SAVEPOINT " + frame.sp_name, err)) {
        return ExecResult{Status::SqlError, err};
    }
    if (!exec_simple(db_, "RELEASE SAVEPOINT " + frame.sp_name, err)) {
        return ExecResult{Status::SqlError, err};
    }
    frames_.pop_back();

    // Preserve merged inner catalog metadata and revert only epoch counters.
    (void)io_catalog;
    cache_.restore_epochs(frame.saved_catalog.schema_epoch, frame.saved_catalog.data_epoch, false);
    return ExecResult{Status::Ok, {}};
}

} // namespace ledgerql::detail
