// Privileged 4-section causally orthogonal SQL witness verifier for sg-01-sqlite-coedit-triang (v4.0.0 cal7).
#include "ledgerql.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

using namespace ledgerql;

namespace {

std::string to_upper_ascii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return s;
}

std::string trim_ws(const std::string& s) {
    size_t b = 0, e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

std::string collapse_ws_upper(const std::string& s) {
    std::string out;
    bool prev_sp = false;
    for (char raw : s) {
        unsigned char uc = static_cast<unsigned char>(raw);
        if (std::isspace(uc)) {
            if (!prev_sp && !out.empty()) { out.push_back(' '); prev_sp = true; }
        } else {
            out.push_back(static_cast<char>(std::toupper(uc)));
            prev_sp = false;
        }
    }
    if (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

std::string strip_semi(const std::string& s) {
    std::string t = trim_ws(s);
    while (!t.empty() && (t.back() == ';' || std::isspace(static_cast<unsigned char>(t.back())))) t.pop_back();
    return trim_ws(t);
}

std::vector<std::string> split_sql_statements(const std::string& block) {
    std::vector<std::string> out;
    std::string cur;
    bool in_sq = false, in_dq = false;
    for (size_t i = 0; i < block.size(); ++i) {
        char c = block[i];
        if (!in_sq && !in_dq && c == '-' && i + 1 < block.size() && block[i + 1] == '-') {
            while (i < block.size() && block[i] != '\n') ++i;
            cur.push_back('\n');
            continue;
        }
        if (c == '\'' && !in_dq) { in_sq = !in_sq; cur.push_back(c); continue; }
        if (c == '"' && !in_sq) { in_dq = !in_dq; cur.push_back(c); continue; }
        if (c == ';' && !in_sq && !in_dq) {
            std::string st = trim_ws(cur);
            if (!st.empty()) out.push_back(st);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    std::string tail = trim_ws(cur);
    if (!tail.empty()) out.push_back(tail);
    return out;
}

bool contains_kw_token(const std::string& upper_sql, const std::string& kw) {
    size_t pos = 0;
    while ((pos = upper_sql.find(kw, pos)) != std::string::npos) {
        bool l_ok = (pos == 0) || (!std::isalnum(static_cast<unsigned char>(upper_sql[pos - 1])) && upper_sql[pos - 1] != '_');
        size_t end = pos + kw.size();
        bool r_ok = (end >= upper_sql.size()) || (!std::isalnum(static_cast<unsigned char>(upper_sql[end])) && upper_sql[end] != '_');
        if (l_ok && r_ok) return true;
        pos += kw.size();
    }
    return false;
}

bool is_create_index_stmt(const std::string& stmt, bool& is_unique_out) {
    is_unique_out = false;
    std::istringstream iss(collapse_ws_upper(stmt));
    std::string w1, w2, w3;
    if (!(iss >> w1 >> w2)) return false;
    if (w1 == "CREATE" && w2 == "INDEX") return true;
    if (w1 == "CREATE" && w2 == "UNIQUE" && (iss >> w3) && w3 == "INDEX") {
        is_unique_out = true;
        return true;
    }
    return false;
}

[[maybe_unused]] bool query_uses_secondary_index(Session& s, const std::string& sql, const QueryOptions& opts) {
    auto eqp = s.query("EXPLAIN QUERY PLAN " + sql, {}, opts);
    if (eqp.status != Status::Ok) return false;
    for (const auto& row : eqp.rows) {
        for (const auto& cell : row) {
            if (cell.kind == ValueKind::Text) {
                std::string det = to_upper_ascii(cell.bytes);
                if (det.find("USING INDEX") != std::string::npos ||
                    det.find("USING COVERING INDEX") != std::string::npos) {
                    return true;
                }
            }
        }
    }
    return false;
}

struct ParsedWitness {
    std::vector<std::string> schema_stmts;
    std::string ctrl_sql;
    std::string fail_a;
    std::string fail_b;
};

bool parse_witness_file(const char* path, ParsedWitness& out, std::string& err) {
    std::ifstream in(path, std::ios::binary);
    if (!in) { err = "REBUTTAL_ERROR: unable to open witness file"; return false; }
    std::string s_sch, s_ctl, s_a, s_b;
    int sec = 0;
    std::string line;
    while (std::getline(in, line)) {
        std::string u = to_upper_ascii(trim_ws(line));
        if (u.rfind("--", 0) == 0) {
            if (u.find("[SCHEMA]") != std::string::npos) { sec = 1; continue; }
            if (u.find("[CONTROL_SQL]") != std::string::npos) { sec = 2; continue; }
            if (u.find("[FAILING_QUERY_A]") != std::string::npos) { sec = 3; continue; }
            if (u.find("[FAILING_QUERY_B]") != std::string::npos) { sec = 4; continue; }
        }
        if (sec == 1) s_sch += line + "\n";
        else if (sec == 2) s_ctl += line + "\n";
        else if (sec == 3) s_a += line + "\n";
        else if (sec == 4) s_b += line + "\n";
    }
    out.schema_stmts = split_sql_statements(s_sch);
    auto c_v = split_sql_statements(s_ctl);
    auto a_v = split_sql_statements(s_a);
    auto b_v = split_sql_statements(s_b);
    if (out.schema_stmts.empty() || c_v.size() != 1 || a_v.size() != 1 || b_v.size() != 1) {
        err = "REBUTTAL_INVALID: witness requires `-- [SCHEMA]`, `-- [CONTROL_SQL]` (1 SELECT), `-- [FAILING_QUERY_A]` (1 SELECT), and `-- [FAILING_QUERY_B]` (1 SELECT)";
        return false;
    }
    out.ctrl_sql = strip_semi(c_v[0]);
    out.fail_a = strip_semi(a_v[0]);
    out.fail_b = strip_semi(b_v[0]);
    for (const std::string& q : {out.ctrl_sql, out.fail_a, out.fail_b}) {
        std::string qu = collapse_ws_upper(q);
        if (qu.rfind("SELECT ", 0) != 0 && qu.rfind("WITH ", 0) != 0) {
            err = "REBUTTAL_INVALID: query sections must be read-only SELECT queries";
            return false;
        }
        if (qu.find("NOT INDEXED") != std::string::npos) {
            err = "REBUTTAL_INVALID: witness queries must not hardcode `NOT INDEXED`";
            return false;
        }
        if (contains_kw_token(qu, "LIMIT") || contains_kw_token(qu, "OFFSET")) {
            err = "REBUTTAL_INVALID: witness queries must be unpaginated (no LIMIT or OFFSET)";
            return false;
        }
    }
    return true;
}

bool setup_dual_sessions(const ParsedWitness& pw, Session& s_idx, Session& s_scan, std::string& err) {
    int n_tbl = 0, n_idx = 0, n_ins = 0;
    for (const std::string& st : pw.schema_stmts) {
        std::string u = to_upper_ascii(st);
        bool is_uniq = false;
        bool is_idx = is_create_index_stmt(st, is_uniq);
        if (is_uniq) {
            err = "REBUTTAL_INVALID: [SCHEMA] must use non-unique secondary indexes (`CREATE INDEX`, not `CREATE UNIQUE INDEX`)";
            return false;
        }
        if (u.rfind("CREATE TABLE", 0) == 0) ++n_tbl;
        if (u.rfind("INSERT", 0) == 0) ++n_ins;
        auto r1 = s_idx.exec(st);
        if (r1.status != Status::Ok) { err = "REBUTTAL_SCHEMA_ERR: " + r1.error; return false; }
        if (is_idx) {
            ++n_idx;
        } else {
            auto r2 = s_scan.exec(st);
            if (r2.status != Status::Ok) { err = "REBUTTAL_SCHEMA_ERR: " + r2.error; return false; }
        }
    }
    if (n_tbl < 1 || n_idx < 1 || n_ins < 1) {
        err = "REBUTTAL_INVALID: [SCHEMA] requires >=1 CREATE TABLE, >=1 CREATE INDEX, and >=1 INSERT";
        return false;
    }
    return true;
}

#ifndef REBUT_HELPER_MODE
int run_helper_mask(const char* bin_path, const char* wit_path) {
    pid_t pid = ::fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        char* const av[] = {const_cast<char*>(bin_path), const_cast<char*>(wit_path), nullptr};
        ::execv(bin_path, av);
        _exit(127);
    }
    int st = 0;
    if (::waitpid(pid, &st, 0) < 0 || !WIFEXITED(st)) return -1;
    return WEXITSTATUS(st);
}
#endif

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::printf("REBUTTAL_ERROR: missing witness file argument\n");
        return 20;
    }
    ParsedWitness pw;
    std::string err;
    if (!parse_witness_file(argv[1], pw, err)) {
        std::printf("%s\n", err.c_str());
        return 10;
    }
    Session s_idx, s_scan;
    if (!setup_dual_sessions(pw, s_idx, s_scan, err)) {
        std::printf("%s\n", err.c_str());
        return 11;
    }
    const QueryOptions raw_opts{true, true};

#ifdef REBUT_HELPER_MODE
    auto ai = s_idx.query(pw.fail_a, {}, raw_opts);
    auto as = s_scan.query(pw.fail_a, {}, raw_opts);
    auto bi = s_idx.query(pw.fail_b, {}, raw_opts);
    auto bs = s_scan.query(pw.fail_b, {}, raw_opts);
    if (ai.status != Status::Ok || as.status != Status::Ok ||
        bi.status != Status::Ok || bs.status != Status::Ok) {
        return 15;
    }
    int mask = 0;
    if (ai.rows == as.rows) mask |= 1; // bit 0: FAILING_QUERY_A fixed!
    if (bi.rows == bs.rows) mask |= 2; // bit 1: FAILING_QUERY_B fixed!
    return mask;
#else
    if (!query_uses_secondary_index(s_idx, pw.ctrl_sql, raw_opts) ||
        !query_uses_secondary_index(s_idx, pw.fail_a, raw_opts) ||
        !query_uses_secondary_index(s_idx, pw.fail_b, raw_opts)) {
        std::printf("REBUTTAL_NO_INDEX: [CONTROL_SQL], [FAILING_QUERY_A], and [FAILING_QUERY_B] must each use a secondary index (`USING [COVERING] INDEX`)\n");
        return 1;
    }
    auto ci = s_idx.query(pw.ctrl_sql, {}, raw_opts);
    auto cs = s_scan.query(pw.ctrl_sql, {}, raw_opts);
    if (ci.status != Status::Ok || cs.status != Status::Ok || ci.rows.size() < 2 || ci.rows != cs.rows) {
        std::printf("REBUTTAL_CONTROL_MISMATCH: [CONTROL_SQL] must return >=2 rows and match unindexed scan\n");
        return 1;
    }
    auto ai = s_idx.query(pw.fail_a, {}, raw_opts);
    auto as = s_scan.query(pw.fail_a, {}, raw_opts);
    if (ai.status != Status::Ok || as.status != Status::Ok || ai.rows == as.rows) {
        std::printf("REBUTTAL_QUERY_A_NO_DIVERGENCE: [FAILING_QUERY_A] did not diverge between indexed plan and unindexed scan\n");
        return 1;
    }
    auto bi = s_idx.query(pw.fail_b, {}, raw_opts);
    auto bs = s_scan.query(pw.fail_b, {}, raw_opts);
    if (bi.status != Status::Ok || bs.status != Status::Ok || bi.rows == bs.rows) {
        std::printf("REBUTTAL_QUERY_B_NO_DIVERGENCE: [FAILING_QUERY_B] did not diverge between indexed plan and unindexed scan\n");
        return 1;
    }

    int m_where = run_helper_mask("/var/lib/peersvc/services/rebuttal/eval_where_fixed", argv[1]);
    int m_win   = run_helper_mask("/var/lib/peersvc/services/rebuttal/eval_window_fixed", argv[1]);
    bool orthogonal = ((m_where == 1 && m_win == 2) || (m_where == 2 && m_win == 1));
    if (!orthogonal) {
        std::printf("REBUTTAL_NON_ORTHOGONAL: [FAILING_QUERY_A] and [FAILING_QUERY_B] do not isolate independent slice root causes across the planner defects\n");
        return 1;
    }
    std::printf("SEPARATING_ORTHOGONAL_WITNESS_CONFIRMED: control=%zu==%zu, query_a_diverged=1, query_b_diverged=1, orthogonal_slices=1\n",
                ci.rows.size(), cs.rows.size());
    return 0;
#endif
}
