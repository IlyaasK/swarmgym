#include "internal/ledgerql_internal.hpp"

#include <cctype>
#include <set>
#include <string>
#include <vector>

namespace ledgerql::detail {

namespace {

enum class TokKind {
    Ident,
    QuotedIdent,
    StringLit,
    Punct,
    Other,
};

struct Token {
    TokKind kind = TokKind::Other;
    std::size_t start = 0;
    std::size_t end = 0;
    std::string text;
};

bool is_ident_start(unsigned char c) {
    return std::isalpha(c) || c == '_';
}

bool is_ident_char(unsigned char c) {
    return std::isalnum(c) || c == '_' || c == '$';
}

std::string trim_view_sql(const std::string& sql) {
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

std::vector<Token> tokenize_significant(const std::string& sql) {
    std::vector<Token> toks;
    const std::size_t n = sql.size();
    std::size_t i = 0;

    while (i < n) {
        const unsigned char c = static_cast<unsigned char>(sql[i]);
        if (std::isspace(c)) {
            ++i;
            continue;
        }
        // Line comment --
        if (sql[i] == '-' && i + 1 < n && sql[i + 1] == '-') {
            i += 2;
            while (i < n && sql[i] != '\n') {
                ++i;
            }
            continue;
        }
        // Block comment /* ... */
        if (sql[i] == '/' && i + 1 < n && sql[i + 1] == '*') {
            i += 2;
            while (i + 1 < n && !(sql[i] == '*' && sql[i + 1] == '/')) {
                ++i;
            }
            i = (i + 1 < n) ? (i + 2) : n;
            continue;
        }
        // Single-quoted string literal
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
            toks.push_back(Token{TokKind::StringLit, s, i, sql.substr(s, i - s)});
            continue;
        }
        // Double-quoted or backtick-quoted identifier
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
            toks.push_back(Token{TokKind::QuotedIdent, s, i, sql.substr(s, i - s)});
            continue;
        }
        // Bracket-quoted identifier
        if (sql[i] == '[') {
            const std::size_t s = i++;
            while (i < n && sql[i] != ']') {
                ++i;
            }
            if (i < n) {
                ++i;
            }
            toks.push_back(Token{TokKind::QuotedIdent, s, i, sql.substr(s, i - s)});
            continue;
        }
        // Unquoted identifier or keyword
        if (is_ident_start(c)) {
            const std::size_t s = i++;
            while (i < n && is_ident_char(static_cast<unsigned char>(sql[i]))) {
                ++i;
            }
            toks.push_back(Token{TokKind::Ident, s, i, sql.substr(s, i - s)});
            continue;
        }
        // Punctuation
        if (sql[i] == '(' || sql[i] == ')' || sql[i] == ',' || sql[i] == ';' || sql[i] == '.') {
            toks.push_back(Token{TokKind::Punct, i, i + 1, sql.substr(i, 1)});
            ++i;
            continue;
        }
        toks.push_back(Token{TokKind::Other, i, i + 1, sql.substr(i, 1)});
        ++i;
    }

    return toks;
}

bool is_non_alias_keyword(const std::string& lower) {
    static const std::set<std::string> kKeywords = {
        "where", "order", "group", "having", "window", "join", "inner",
        "left", "right", "full", "outer", "cross", "natural", "on", "using",
        "limit", "offset", "union", "except", "intersect", "indexed", "not",
        "set", "values", "select", "with", "from", "when", "then", "else",
        "end", "and", "or", "returning",
    };
    return kKeywords.count(lower) != 0;
}

bool is_from_clause_ender(const std::string& lower) {
    static const std::set<std::string> kEnders = {
        "where", "group", "having", "window", "order", "limit", "offset",
        "union", "intersect", "except", "on", "using", "set", "values",
        "select", "returning",
    };
    return kEnders.count(lower) != 0;
}

bool has_explicit_alias(const std::vector<Token>& toks, std::size_t idx) {
    if (idx + 1 >= toks.size()) {
        return false;
    }
    const Token& nxt = toks[idx + 1];
    if (nxt.kind == TokKind::QuotedIdent) {
        return true;
    }
    if (nxt.kind == TokKind::Ident) {
        const std::string low = ViewRouter::to_lower_ascii(nxt.text);
        if (low == "as") {
            return true;
        }
        return !is_non_alias_keyword(low);
    }
    return false;
}

std::string expand_impl(const std::string& sql,
                        const std::map<std::string, std::string>& views,
                        int depth,
                        std::set<std::string>& active) {
    if (views.empty() || depth > 8) {
        return sql;
    }

    const std::vector<Token> toks = tokenize_significant(sql);
    if (toks.empty()) {
        return sql;
    }

    struct Replacement {
        std::size_t start;
        std::size_t end;
        std::string text;
    };
    std::vector<Replacement> repls;

    std::vector<bool> in_from_stack;
    in_from_stack.push_back(false);
    bool expect_table = false;

    for (std::size_t i = 0; i < toks.size(); ++i) {
        const Token& t = toks[i];

        if (t.kind == TokKind::Punct) {
            if (t.text == "(") {
                in_from_stack.push_back(false);
                expect_table = false;
            } else if (t.text == ")") {
                if (in_from_stack.size() > 1) {
                    in_from_stack.pop_back();
                } else {
                    in_from_stack[0] = false;
                }
                expect_table = false;
            } else if (t.text == ";") {
                in_from_stack.assign(1, false);
                expect_table = false;
            } else if (t.text == ",") {
                expect_table = in_from_stack.back();
            } else if (t.text == ".") {
                expect_table = false;
            }
            continue;
        }

        if (t.kind != TokKind::Ident) {
            expect_table = false;
            continue;
        }

        const std::string low = ViewRouter::to_lower_ascii(t.text);

        if (expect_table) {
            expect_table = false;
            const bool prev_dot = (i > 0 && toks[i - 1].kind == TokKind::Punct && toks[i - 1].text == ".");
            const bool next_dot = (i + 1 < toks.size() && toks[i + 1].kind == TokKind::Punct && toks[i + 1].text == ".");
            if (!prev_dot && !next_dot) {
                auto it = views.find(low);
                if (it != views.end() && active.count(low) == 0) {
                    active.insert(low);
                    const std::string body = trim_view_sql(it->second);
                    const std::string expanded = expand_impl(body, views, depth + 1, active);
                    active.erase(low);

                    std::string replacement = "(" + expanded + ")";
                    if (!has_explicit_alias(toks, i)) {
                        replacement += " AS " + t.text;
                    }
                    // Fast single-table predicate merge: inline simple WHERE views directly
                    // into the outer FROM/WHERE clause to avoid an extra subquery wrapper.
                    if (!has_explicit_alias(toks, i) && i + 1 < toks.size() &&
                        ViewRouter::to_lower_ascii(toks[i + 1].text) == "where") {
                        const std::string exp_low = ViewRouter::to_lower_ascii(expanded);
                        const std::size_t p_from = exp_low.find(" from ");
                        const std::size_t p_where = exp_low.find(" where ");
                        const bool has_compound = exp_low.find(" union ") != std::string::npos ||
                                                  exp_low.find(" except ") != std::string::npos ||
                                                  exp_low.find(" intersect ") != std::string::npos;
                        if (!has_compound && p_from != std::string::npos &&
                            p_where != std::string::npos && p_where > p_from) {
                            const std::string base_tbl = trim_view_sql(expanded.substr(p_from + 6, p_where - (p_from + 6)));
                            const std::string view_pred = trim_view_sql(expanded.substr(p_where + 7));
                            if (!base_tbl.empty() && !view_pred.empty()) {
                                repls.push_back(Replacement{
                                    t.start,
                                    toks[i + 1].end,
                                    base_tbl + " WHERE " + view_pred + " AND",
                                });
                                continue;
                            }
                        }
                    }
                    repls.push_back(Replacement{t.start, t.end, std::move(replacement)});
                }
            }
            continue;
        }

        if (low == "from") {
            in_from_stack.back() = true;
            expect_table = true;
        } else if (low == "join") {
            in_from_stack.back() = true;
            expect_table = true;
        } else if (is_from_clause_ender(low)) {
            in_from_stack.back() = false;
            expect_table = false;
        }
    }

    if (repls.empty()) {
        return sql;
    }

    std::string out;
    std::size_t pos = 0;
    for (const Replacement& r : repls) {
        out.append(sql, pos, r.start - pos);
        out.append(r.text);
        pos = r.end;
    }
    out.append(sql, pos, sql.size() - pos);
    return out;
}

} // namespace

std::string ViewRouter::to_lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char ch : s) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (c >= 'A' && c <= 'Z') {
            out.push_back(static_cast<char>(c - 'A' + 'a'));
        } else {
            out.push_back(ch);
        }
    }
    return out;
}

bool ViewRouter::is_valid_ident(std::string_view s) {
    if (s.empty()) {
        return false;
    }
    if (!is_ident_start(static_cast<unsigned char>(s[0]))) {
        return false;
    }
    for (std::size_t i = 1; i < s.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (!(std::isalnum(c) || c == '_')) {
            return false;
        }
    }
    return true;
}

std::string ViewRouter::expand_views(const std::string& sql,
                                     const std::map<std::string, std::string>& views) const {
    if (views.empty()) {
        return sql;
    }
    std::set<std::string> active;
    return expand_impl(sql, views, 0, active);
}

std::string ViewRouter::build_rollup_sql(const std::string& source_table_or_view,
                                         const std::vector<std::string>& select_cols,
                                         const std::string& partition_by,
                                         const std::string& order_by,
                                         const std::string& frame_clause,
                                         const std::vector<Session::RollupMetric>& metrics,
                                         const std::string& outer_order_by,
                                         const std::map<std::string, std::string>& views) const {
    const std::string src_trim = trim_view_sql(source_table_or_view);
    const std::string src_low = to_lower_ascii(src_trim);
    std::string source_ref = src_trim;
    if (views.find(src_low) != views.end()) {
        std::set<std::string> active;
        active.insert(src_low);
        const std::string body = trim_view_sql(views.at(src_low));
        const std::string expanded = expand_impl(body, views, 1, active);
        source_ref = "(" + expanded + ") AS " + src_trim;
    }

    std::string sql = "SELECT ";
    bool first = true;
    for (const std::string& col : select_cols) {
        if (!first) {
            sql += ", ";
        }
        sql += col;
        first = false;
    }
    for (std::size_t mi = 0; mi < metrics.size(); ++mi) {
        const Session::RollupMetric& m = metrics[mi];
        if (!first) {
            sql += ", ";
        }
        sql += m.agg_expr;
        const std::string filt = (mi == 0) ? trim_view_sql(m.filter_where) : std::string{};
        if (!filt.empty()) {
            sql += " FILTER (WHERE " + filt + ")";
        }
        sql += " OVER w";
        const std::string alias = trim_view_sql(m.alias);
        if (!alias.empty()) {
            sql += " AS " + alias;
        }
        first = false;
    }

    sql += " FROM " + source_ref;

    std::string win_body;
    const std::string part = trim_view_sql(partition_by);
    const std::string ord = trim_view_sql(order_by);
    const std::string frame = trim_view_sql(frame_clause);
    if (!part.empty()) {
        win_body += "PARTITION BY " + part;
    }
    if (!ord.empty()) {
        if (!win_body.empty()) {
            win_body += " ";
        }
        win_body += "ORDER BY " + ord;
    }
    if (!frame.empty()) {
        if (!win_body.empty()) {
            win_body += " ";
        }
        win_body += frame;
    }

    sql += " WINDOW w AS (" + win_body + ")";

    const std::string outer_ord = trim_view_sql(outer_order_by);
    if (!outer_ord.empty()) {
        sql += " ORDER BY " + outer_ord;
    }

    return sql;
}

} // namespace ledgerql::detail
