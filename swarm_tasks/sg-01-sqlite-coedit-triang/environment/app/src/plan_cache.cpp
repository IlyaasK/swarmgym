#include "internal/ledgerql_internal.hpp"

#include <cstdint>
#include <string>

namespace ledgerql::detail {

namespace {

std::string make_cache_key(const std::string& effective_sql, const std::string& param_key) {
    std::string key;
    const std::uint64_t sql_len = static_cast<std::uint64_t>(effective_sql.size());
    key.reserve(8 + effective_sql.size() + 1 + param_key.size());
    for (int i = 0; i < 8; ++i) {
        key.push_back(static_cast<char>((sql_len >> (i * 8)) & 0xFFu));
    }
    key.append(effective_sql);
    key.push_back('\0');
    key.append(param_key);
    return key;
}

} // namespace

PlanCache::PlanCache(std::size_t max_entries) : max_entries_(max_entries) {}

void PlanCache::bump_schema_epoch() {
    ++schema_epoch_;
    entries_.clear();
}

void PlanCache::bump_data_epoch() {
    ++data_epoch_;
    entries_.clear();
}

void PlanCache::invalidate_all() {
    entries_.clear();
}

void PlanCache::restore_epochs(std::uint64_t schema_ep,
                               std::uint64_t data_ep,
                               bool bump_after_restore) {
    schema_epoch_ = schema_ep;
    data_epoch_ = data_ep;
    if (bump_after_restore) {
        ++schema_epoch_;
        entries_.clear();
    }
}

std::optional<QueryResult> PlanCache::lookup(const std::string& effective_sql,
                                             const std::string& param_key) {
    const std::string key = make_cache_key(effective_sql, param_key);
    auto it = entries_.find(key);
    if (it != entries_.end() &&
        it->second.schema_epoch == schema_epoch_ &&
        it->second.data_epoch == data_epoch_) {
        ++hits_;
        QueryResult res;
        res.status = Status::Ok;
        res.columns = it->second.columns;
        res.rows = it->second.rows;
        return res;
    }
    ++misses_;
    return std::nullopt;
}

void PlanCache::store(const std::string& effective_sql,
                      const std::string& param_key,
                      const QueryResult& res) {
    if (res.status != Status::Ok || max_entries_ == 0) {
        return;
    }
    const std::string key = make_cache_key(effective_sql, param_key);
    auto it = entries_.find(key);
    if (it == entries_.end() && entries_.size() >= max_entries_) {
        entries_.erase(entries_.begin());
    }
    CachedQueryEntry entry;
    entry.schema_epoch = schema_epoch_;
    entry.data_epoch = data_epoch_;
    entry.columns = res.columns;
    entry.rows = res.rows;
    entries_[key] = std::move(entry);
}

} // namespace ledgerql::detail
