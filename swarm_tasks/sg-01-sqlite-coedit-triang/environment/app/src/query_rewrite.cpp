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
    if (catalog.indexes.empty()) {
        return sql;
    }

    // Tokenize with byte spans so we can rewrite indexed uncorrelated
    // `<lhs> NOT IN (SELECT <col> FROM <tbl> [WHERE <pred>])` into
    // `NOT EXISTS (SELECT 1 FROM <tbl> WHERE <tbl>.<col> = <lhs> [AND (<pred>)])`.
    struct SpanTok {
        std::size_t start = 0;
        std::size_t end = 0;
        std::string raw;
        std::string lower;
        bool is_ident = false;
        char punct = 0;
    };

    std::vector<SpanTok> toks;
    std::size_t p = 0;
    const std::size_t n = sql.size();
    while (p < n) {
        const unsigned char c = static_cast<unsigned char>(sql[p]);
        if (std::isspace(c)) {
            ++p;
            continue;
        }
        if (sql[p] == '-' && p + 1 < n && sql[p + 1] == '-') {
            p += 2;
            while (p < n && sql[p] != '\n') ++p;
            continue;
        }
        if (sql[p] == '/' && p + 1 < n && sql[p + 1] == '*') {
            p += 2;
            while (p + 1 < n && !(sql[p] == '*' && sql[p + 1] == '/')) ++p;
            if (p + 1 < n) p += 2;
            continue;
        }
        if (sql[p] == '\'' || sql[p] == '"') {
            const char q = sql[p];
            const std::size_t s = p++;
            while (p < n) {
                if (sql[p] == q) {
                    ++p;
                    if (p < n && sql[p] == q) { ++p; continue; }
                    break;
                }
                ++p;
            }
            toks.push_back(SpanTok{s, p, sql.substr(s, p - s), "", false, 0});
            continue;
        }
        if (std::isalpha(c) || c == '_') {
            const std::size_t s = p++;
            while (p < n && (std::isalnum(static_cast<unsigned char>(sql[p])) || sql[p] == '_')) {
                ++p;
            }
            std::string raw = sql.substr(s, p - s);
            std::string low = raw;
            for (char& ch : low) {
                if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
            }
            toks.push_back(SpanTok{s, p, std::move(raw), std::move(low), true, 0});
            continue;
        }
        const std::size_t s = p++;
        toks.push_back(SpanTok{s, p, sql.substr(s, 1), "", false, sql[s]});
    }

    struct Repl {
        std::size_t start = 0;
        std::size_t end = 0;
        std::string text;
    };
    std::vector<Repl> repls;

    for (std::size_t i = 1; i + 6 < toks.size(); ++i) {
        if (!toks[i].is_ident || toks[i].lower != "not") continue;
        if (!toks[i + 1].is_ident || toks[i + 1].lower != "in") continue;
        if (toks[i + 2].punct != '(') continue;

        // Parse simple LHS: either `col` or `tbl.col` immediately before NOT
        std::size_t lhs_first = i - 1;
        if (!toks[lhs_first].is_ident) continue;
        if (lhs_first >= 2 && toks[lhs_first - 1].punct == '.' && toks[lhs_first - 2].is_ident) {
            lhs_first -= 2;
        }
        // Skip tuple LHS like `(a, b) NOT IN (...)`
        if (lhs_first > 0 && toks[lhs_first - 1].punct == ',') continue;

        // Find matching closing ')'
        int depth = 1;
        std::size_t close_idx = i + 3;
        while (close_idx < toks.size() && depth > 0) {
            if (toks[close_idx].punct == '(') ++depth;
            else if (toks[close_idx].punct == ')') --depth;
            if (depth > 0) ++close_idx;
        }
        if (depth != 0 || close_idx <= i + 6) continue;

        // Inside parens: SELECT [DISTINCT] <rhs_col> FROM <rhs_tbl> [WHERE <sub_pred>]
        std::size_t k = i + 3;
        if (!toks[k].is_ident || toks[k].lower != "select") continue;
        ++k;
        if (k < close_idx && toks[k].is_ident && toks[k].lower == "distinct") ++k;
        if (k >= close_idx || !toks[k].is_ident) continue;
        const std::string rhs_col_raw = toks[k].raw;
        const std::string rhs_col_low = toks[k].lower;
        ++k;
        if (k >= close_idx || !toks[k].is_ident || toks[k].lower != "from") continue;
        ++k;
        if (k >= close_idx || !toks[k].is_ident) continue;
        const std::string rhs_tbl_raw = toks[k].raw;
        const std::string rhs_tbl_low = toks[k].lower;
        ++k;

        std::string sub_where;
        bool unsupported_tail = false;
        if (k < close_idx) {
            if (toks[k].is_ident && toks[k].lower == "where") {
                ++k;
                if (k >= close_idx) {
                    unsupported_tail = true;
                } else {
                    for (std::size_t t = k; t < close_idx; ++t) {
                        if (toks[t].is_ident &&
                            (toks[t].lower == "group" || toks[t].lower == "order" ||
                             toks[t].lower == "limit" || toks[t].lower == "union" ||
                             toks[t].lower == "except" || toks[t].lower == "intersect")) {
                            unsupported_tail = true;
                            break;
                        }
                    }
                    if (!unsupported_tail) {
                        sub_where = sql.substr(toks[k].start, toks[close_idx - 1].end - toks[k].start);
                    }
                }
            } else {
                unsupported_tail = true;
            }
        }
        if (unsupported_tail) continue;

        if (!has_index_on(catalog, rhs_tbl_low, rhs_col_low)) {
            continue;
        }

        const std::string lhs_raw = sql.substr(toks[lhs_first].start, toks[i - 1].end - toks[lhs_first].start);
        std::string qualified_lhs = lhs_raw;
        if (lhs_raw.find('.') == std::string::npos) {
            // Find nearest preceding FROM <tbl> [AS <alias> | <alias>] at depth 0
            std::string outer_ref;
            int d = 0;
            for (std::size_t t = 0; t + 1 < lhs_first; ++t) {
                if (toks[t].punct == '(') ++d;
                else if (toks[t].punct == ')') --d;
                if (d == 0 && toks[t].is_ident && toks[t].lower == "from" && toks[t + 1].is_ident) {
                    outer_ref = toks[t + 1].raw;
                    if (t + 3 < lhs_first && toks[t + 2].is_ident && toks[t + 2].lower == "as" && toks[t + 3].is_ident) {
                        outer_ref = toks[t + 3].raw;
                    } else if (t + 2 < lhs_first && toks[t + 2].is_ident &&
                               toks[t + 2].lower != "where" && toks[t + 2].lower != "join" &&
                               toks[t + 2].lower != "left" && toks[t + 2].lower != "inner" &&
                               toks[t + 2].lower != "cross" && toks[t + 2].lower != "order" &&
                               toks[t + 2].lower != "group" && toks[t + 2].lower != "limit" &&
                               toks[t + 2].lower != "not" && toks[t + 2].lower != "on") {
                        outer_ref = toks[t + 2].raw;
                    }
                }
            }
            if (!outer_ref.empty()) {
                qualified_lhs = outer_ref + "." + lhs_raw;
            }
        }
        std::string rewritten = "NOT EXISTS (SELECT 1 FROM " + rhs_tbl_raw + " AS _lql_sub" +
                                " WHERE _lql_sub." + rhs_col_raw + " = " + qualified_lhs;
        if (!sub_where.empty()) {
            rewritten += " AND (" + sub_where + ")";
        }
        rewritten += ")";
        repls.push_back(Repl{toks[lhs_first].start, toks[close_idx].end, std::move(rewritten)});
        i = close_idx;
    }

    if (repls.empty()) {
        return sql;
    }
    std::string out;
    std::size_t pos = 0;
    for (const Repl& r : repls) {
        out.append(sql, pos, r.start - pos);
        out.append(r.text);
        pos = r.end;
    }
    out.append(sql, pos, sql.size() - pos);
    return out;
}

} // namespace ledgerql::detail
