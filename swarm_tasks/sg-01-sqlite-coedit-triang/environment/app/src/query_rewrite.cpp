#include "internal/ledgerql_internal.hpp"

#include <cctype>
#include <string>
#include <vector>

namespace ledgerql::detail {

namespace {

struct DdlToken {
    bool is_ident = false;
    std::string raw;
    std::string lower;
};

std::string unquote_ident(const std::string& raw) {
    if (raw.size() >= 2) {
        const char a = raw.front();
        const char b = raw.back();
        if ((a == '"' && b == '"') || (a == '`' && b == '`') || (a == '[' && b == ']')) {
            return raw.substr(1, raw.size() - 2);
        }
    }
    return raw;
}

std::vector<DdlToken> tokenize_ddl(const std::string& sql) {
    std::vector<DdlToken> toks;
    const std::size_t n = sql.size();
    std::size_t i = 0;

    while (i < n) {
        const unsigned char c = static_cast<unsigned char>(sql[i]);
        if (std::isspace(c)) {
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
        if (sql[i] == '\'') {
            const std::size_t s = i++;
            while (i < n) {
                if (sql[i] == '\'') {
                    if (i + 1 < n && sql[i + 1] == '\'') {
                        i += 2;
                        continue;
                    }
                    ++i;
                    break;
                }
                ++i;
            }
            std::string raw = sql.substr(s, i - s);
            toks.push_back(DdlToken{false, raw, ViewRouter::to_lower_ascii(raw)});
            continue;
        }
        if (sql[i] == '"' || sql[i] == '`') {
            const char q = sql[i];
            const std::size_t s = i++;
            while (i < n) {
                if (sql[i] == q) {
                    if (i + 1 < n && sql[i + 1] == q) {
                        i += 2;
                        continue;
                    }
                    ++i;
                    break;
                }
                ++i;
            }
            std::string unq = unquote_ident(sql.substr(s, i - s));
            toks.push_back(DdlToken{true, unq, ViewRouter::to_lower_ascii(unq)});
            continue;
        }
        if (sql[i] == '[') {
            const std::size_t s = i++;
            while (i < n && sql[i] != ']') {
                ++i;
            }
            if (i < n) {
                ++i;
            }
            std::string unq = unquote_ident(sql.substr(s, i - s));
            toks.push_back(DdlToken{true, unq, ViewRouter::to_lower_ascii(unq)});
            continue;
        }
        if (std::isalpha(c) || c == '_') {
            const std::size_t s = i++;
            while (i < n && (std::isalnum(static_cast<unsigned char>(sql[i])) || sql[i] == '_' || sql[i] == '$')) {
                ++i;
            }
            std::string raw = sql.substr(s, i - s);
            toks.push_back(DdlToken{true, raw, ViewRouter::to_lower_ascii(raw)});
            continue;
        }
        std::string raw = sql.substr(i, 1);
        toks.push_back(DdlToken{false, raw, raw});
        ++i;
    }

    return toks;
}

std::string consume_qualified_name(const std::vector<DdlToken>& toks, std::size_t& pos) {
    if (pos >= toks.size() || !toks[pos].is_ident) {
        return {};
    }
    std::string name = toks[pos++].lower;
    if (pos + 1 < toks.size() && toks[pos].raw == "." && toks[pos + 1].is_ident) {
        ++pos; // skip '.'
        name = toks[pos++].lower;
    }
    return name;
}

} // namespace

QueryRewriter::StmtClass QueryRewriter::classify_sql(const std::string& sql) const {
    const std::vector<DdlToken> toks = tokenize_ddl(sql);
    if (toks.empty() || !toks[0].is_ident) {
        return StmtClass::Dml;
    }
    const std::string& first = toks[0].lower;
    if (first == "select" || first == "with" || first == "values") {
        return StmtClass::ReadOnly;
    }
    if (first == "insert" || first == "update" || first == "delete" || first == "replace") {
        return StmtClass::Dml;
    }
    if (first == "create" || first == "drop" || first == "alter" || first == "analyze" ||
        first == "reindex" || first == "vacuum") {
        return StmtClass::Ddl;
    }
    return StmtClass::Dml;
}

void QueryRewriter::observe_ddl(const std::string& sql, CatalogSnapshot& io_catalog) const {
    const std::vector<DdlToken> toks = tokenize_ddl(sql);
    if (toks.size() < 3 || !toks[0].is_ident) {
        return;
    }

    if (toks[0].lower == "create") {
        std::size_t p = 1;
        if (p < toks.size() && toks[p].lower == "unique") {
            ++p;
        }
        if (p >= toks.size() || toks[p].lower != "index") {
            return;
        }
        ++p;
        if (p + 2 < toks.size() && toks[p].lower == "if" && toks[p + 1].lower == "not" &&
            toks[p + 2].lower == "exists") {
            p += 3;
        }
        const std::string idx_name = consume_qualified_name(toks, p);
        if (idx_name.empty() || p >= toks.size() || toks[p].lower != "on") {
            return;
        }
        ++p;
        const std::string tbl_name = consume_qualified_name(toks, p);
        if (tbl_name.empty() || p >= toks.size() || toks[p].raw != "(") {
            return;
        }
        ++p; // skip '('

        std::vector<IndexedColumnRef> refs;
        int depth = 1;
        bool at_item_start = true;
        while (p < toks.size() && depth > 0) {
            if (toks[p].raw == "(") {
                ++depth;
                at_item_start = false;
                ++p;
                continue;
            }
            if (toks[p].raw == ")") {
                --depth;
                ++p;
                continue;
            }
            if (depth == 1 && toks[p].raw == ",") {
                at_item_start = true;
                ++p;
                continue;
            }
            if (depth == 1 && at_item_start) {
                at_item_start = false;
                if (toks[p].is_ident) {
                    std::string col = toks[p].lower;
                    if (p + 1 < toks.size() && toks[p + 1].raw == "(") {
                        // Expression index item (e.g. lower(code)) — skip function call
                        ++p;
                        continue;
                    }
                    if (p + 2 < toks.size() && toks[p + 1].raw == "." && toks[p + 2].is_ident) {
                        col = toks[p + 2].lower;
                        p += 2;
                    }
                    refs.push_back(IndexedColumnRef{tbl_name, col});
                }
            }
            ++p;
        }
        io_catalog.indexes[idx_name] = std::move(refs);
        return;
    }

    if (toks[0].lower == "drop") {
        std::size_t p = 1;
        if (p >= toks.size()) {
            return;
        }
        const std::string kind = toks[p++].lower;
        if (p + 1 < toks.size() && toks[p].lower == "if" && toks[p + 1].lower == "exists") {
            p += 2;
        }
        const std::string name = consume_qualified_name(toks, p);
        if (name.empty()) {
            return;
        }
        if (kind == "index") {
            io_catalog.indexes.erase(name);
        } else if (kind == "table") {
            for (auto it = io_catalog.indexes.begin(); it != io_catalog.indexes.end();) {
                bool belongs = false;
                for (const IndexedColumnRef& ref : it->second) {
                    if (ref.table_lower == name) {
                        belongs = true;
                        break;
                    }
                }
                if (belongs) {
                    it = io_catalog.indexes.erase(it);
                } else {
                    ++it;
                }
            }
        }
        return;
    }

    if (toks[0].lower == "alter" && toks[1].lower == "table") {
        std::size_t p = 2;
        const std::string old_name = consume_qualified_name(toks, p);
        if (old_name.empty()) {
            return;
        }
        if (p + 2 < toks.size() && toks[p].lower == "rename" && toks[p + 1].lower == "to") {
            p += 2;
            const std::string new_name = consume_qualified_name(toks, p);
            if (!new_name.empty()) {
                for (auto& kv : io_catalog.indexes) {
                    for (IndexedColumnRef& ref : kv.second) {
                        if (ref.table_lower == old_name) {
                            ref.table_lower = new_name;
                        }
                    }
                }
            }
        }
    }
}

bool QueryRewriter::has_index_on(const CatalogSnapshot& catalog,
                                 const std::string& table_lower,
                                 const std::string& col_lower) const {
    for (const auto& kv : catalog.indexes) {
        for (const IndexedColumnRef& ref : kv.second) {
            if (ref.table_lower == table_lower && ref.col_lower == col_lower) {
                return true;
            }
        }
    }
    return false;
}

std::string QueryRewriter::rewrite(const std::string& sql,
                                   const CatalogSnapshot& catalog) const {
    (void)catalog;
    return sql;
}

} // namespace ledgerql::detail
