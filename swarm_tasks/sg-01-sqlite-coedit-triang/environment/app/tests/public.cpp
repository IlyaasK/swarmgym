#include "ledgerql.hpp"

#include <cmath>
#include <cstdint>
#include <functional>
#include <iostream>
#include <string>
#include <vector>

using ledgerql::QueryOptions;
using ledgerql::QueryResult;
using ledgerql::Row;
using ledgerql::Session;
using ledgerql::Status;
using ledgerql::Value;
using ledgerql::ValueKind;

namespace {

bool approx_eq(double a, double b, double eps = 1e-12) {
    return std::fabs(a - b) <= eps;
}

bool value_eq(const Value& a, const Value& b) {
    if (a.kind != b.kind) return false;
    if (a.kind == ValueKind::Double) return approx_eq(a.f64, b.f64);
    return a == b;
}

bool rows_eq(const std::vector<Row>& a, const std::vector<Row>& b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (a[i].size() != b[i].size()) return false;
        for (std::size_t j = 0; j < a[i].size(); ++j) {
            if (!value_eq(a[i][j], b[i][j])) return false;
        }
    }
    return true;
}

bool must_exec(Session& s, const std::string& sql, const std::vector<Value>& params = {}) {
    return s.exec(sql, params).status == Status::Ok;
}

// ============================================================================
// Idiom 1: Tuple IN & DISTINCT subqueries (5 tests)
// ============================================================================

bool test_tuple_in_composite_index() {
    Session s;
    if (!must_exec(s, "CREATE TABLE users(principal TEXT, role TEXT, active INT)")) return false;
    if (!must_exec(s, "CREATE TABLE grants(principal TEXT, role TEXT, note TEXT)")) return false;
    if (!must_exec(s, "CREATE INDEX idx_grants_pr ON grants(principal, role)")) return false;
    if (!must_exec(s, "INSERT INTO users VALUES ('alice','admin',1),('alice','viewer',1),('bob','admin',1),('carol','ops',0)")) return false;
    if (!must_exec(s, "INSERT INTO grants VALUES ('alice','admin','g1'),('alice','admin','g2'),('carol','ops','g3')")) return false;

    const std::string q =
        "SELECT principal, role FROM users "
        "WHERE (principal, role) IN (SELECT DISTINCT principal, role FROM grants) "
        "ORDER BY principal, role";
    auto r1 = s.query(q);
    auto r2 = s.query(q, {}, QueryOptions{true, true});
    if (r1.status != Status::Ok || r2.status != Status::Ok) return false;

    std::vector<Row> expected = {
        {Value::make_text("alice"), Value::make_text("admin")},
        {Value::make_text("carol"), Value::make_text("ops")},
    };
    return rows_eq(r1.rows, expected) && rows_eq(r2.rows, expected);
}

bool test_scalar_in_and_not_in_no_nulls() {
    Session s;
    if (!must_exec(s, "CREATE TABLE items(id INT PRIMARY KEY, grp INT NOT NULL)")) return false;
    if (!must_exec(s, "CREATE TABLE blocked(grp INT NOT NULL)")) return false;
    if (!must_exec(s, "INSERT INTO items VALUES (1,10),(2,20),(3,30),(4,20)")) return false;
    if (!must_exec(s, "INSERT INTO blocked VALUES (20),(40)")) return false;

    auto r_in = s.query("SELECT id FROM items WHERE grp IN (SELECT grp FROM blocked) ORDER BY id");
    auto r_nin = s.query("SELECT id FROM items WHERE grp NOT IN (SELECT grp FROM blocked) ORDER BY id");
    if (r_in.status != Status::Ok || r_nin.status != Status::Ok) return false;

    return rows_eq(r_in.rows, {{Value::make_int(2)}, {Value::make_int(4)}}) &&
           rows_eq(r_nin.rows, {{Value::make_int(1)}, {Value::make_int(3)}});
}

bool test_union_and_union_all() {
    Session s;
    if (!must_exec(s, "CREATE TABLE a(k INT)")) return false;
    if (!must_exec(s, "CREATE TABLE b(k INT)")) return false;
    if (!must_exec(s, "INSERT INTO a VALUES (1),(2),(2)")) return false;
    if (!must_exec(s, "INSERT INTO b VALUES (2),(3)")) return false;

    auto ru = s.query("SELECT k FROM a UNION SELECT k FROM b ORDER BY k");
    auto rua = s.query("SELECT k FROM a UNION ALL SELECT k FROM b ORDER BY k");
    if (ru.status != Status::Ok || rua.status != Status::Ok) return false;

    return rows_eq(ru.rows, {{Value::make_int(1)}, {Value::make_int(2)}, {Value::make_int(3)}}) &&
           rows_eq(rua.rows, {{Value::make_int(1)}, {Value::make_int(2)}, {Value::make_int(2)},
                              {Value::make_int(2)}, {Value::make_int(3)}});
}

bool test_except_and_intersect() {
    Session s;
    if (!must_exec(s, "CREATE TABLE lhs(k INT)")) return false;
    if (!must_exec(s, "CREATE TABLE rhs(k INT)")) return false;
    if (!must_exec(s, "INSERT INTO lhs VALUES (1),(2),(3),(3)")) return false;
    if (!must_exec(s, "INSERT INTO rhs VALUES (2),(4)")) return false;

    auto re = s.query("SELECT k FROM lhs EXCEPT SELECT k FROM rhs ORDER BY k");
    auto ri = s.query("SELECT k FROM lhs INTERSECT SELECT k FROM rhs ORDER BY k");
    if (re.status != Status::Ok || ri.status != Status::Ok) return false;

    return rows_eq(re.rows, {{Value::make_int(1)}, {Value::make_int(3)}}) &&
           rows_eq(ri.rows, {{Value::make_int(2)}});
}

bool test_cte_and_recursive_cte() {
    Session s;
    auto r = s.query(
        "WITH RECURSIVE seq(n) AS ("
        "  SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 5"
        "), sq(n, s) AS ("
        "  SELECT n, n * n FROM seq"
        ") SELECT n, s FROM sq ORDER BY n");
    if (r.status != Status::Ok) return false;

    std::vector<Row> expected = {
        {Value::make_int(1), Value::make_int(1)},
        {Value::make_int(2), Value::make_int(4)},
        {Value::make_int(3), Value::make_int(9)},
        {Value::make_int(4), Value::make_int(16)},
        {Value::make_int(5), Value::make_int(25)},
    };
    return rows_eq(r.rows, expected);
}

// ============================================================================
// Idiom 2: Mixed Collations (5 tests)
// ============================================================================

bool test_collate_nocase_order_and_eq() {
    Session s;
    if (!must_exec(s, "CREATE TABLE accts(id INT PRIMARY KEY, name TEXT COLLATE NOCASE)")) return false;
    if (!must_exec(s, "INSERT INTO accts VALUES (1,'beta'),(2,'Alpha'),(3,'gamma'),(4,'alpha')")) return false;

    auto req = s.query("SELECT id FROM accts WHERE name = 'ALPHA' ORDER BY id");
    auto rord = s.query("SELECT id FROM accts ORDER BY name, id");
    if (req.status != Status::Ok || rord.status != Status::Ok) return false;

    return rows_eq(req.rows, {{Value::make_int(2)}, {Value::make_int(4)}}) &&
           rows_eq(rord.rows, {{Value::make_int(2)}, {Value::make_int(4)},
                               {Value::make_int(1)}, {Value::make_int(3)}});
}

bool test_collate_rtrim_comparison() {
    Session s;
    if (!must_exec(s, "CREATE TABLE codes(id INT PRIMARY KEY, code TEXT COLLATE RTRIM)")) return false;
    if (!must_exec(s, "INSERT INTO codes VALUES (1,'ABC'),(2,'ABC   '),(3,'ABCD')")) return false;

    auto r = s.query("SELECT id FROM codes WHERE code = 'ABC ' ORDER BY id");
    if (r.status != Status::Ok) return false;
    return rows_eq(r.rows, {{Value::make_int(1)}, {Value::make_int(2)}});
}

bool test_collate_binary_explicit() {
    Session s;
    if (!must_exec(s, "CREATE TABLE tags(id INT PRIMARY KEY, tag TEXT COLLATE NOCASE)")) return false;
    if (!must_exec(s, "INSERT INTO tags VALUES (1,'Alpha'),(2,'alpha'),(3,'ALPHA')")) return false;

    auto r = s.query("SELECT id FROM tags WHERE tag = 'alpha' COLLATE BINARY ORDER BY id");
    if (r.status != Status::Ok) return false;
    return rows_eq(r.rows, {{Value::make_int(2)}});
}

bool test_collate_nocase_group_by() {
    Session s;
    if (!must_exec(s, "CREATE TABLE sales(region TEXT COLLATE NOCASE, amt INT)")) return false;
    if (!must_exec(s, "INSERT INTO sales VALUES ('East',10),('east',15),('WEST',20),('west',5)")) return false;

    auto r = s.query("SELECT lower(region) AS reg, SUM(amt) AS total FROM sales GROUP BY region ORDER BY reg");
    if (r.status != Status::Ok) return false;
    std::vector<Row> expected = {
        {Value::make_text("east"), Value::make_int(25)},
        {Value::make_text("west"), Value::make_int(25)},
    };
    return rows_eq(r.rows, expected);
}

bool test_strict_table_type_enforcement() {
    Session s;
    if (!must_exec(s, "CREATE TABLE typed_rows(id INT PRIMARY KEY, val REAL, label TEXT) STRICT")) return false;
    if (!must_exec(s, "INSERT INTO typed_rows VALUES (1, 2.5, 'ok')")) return false;

    auto bad = s.exec("INSERT INTO typed_rows VALUES (2, 'not_a_real', 'bad')");
    auto r = s.query("SELECT id, val, label FROM typed_rows ORDER BY id");
    if (bad.status != Status::SqlError || r.status != Status::Ok) return false;

    return rows_eq(r.rows, {{Value::make_int(1), Value::make_double(2.5), Value::make_text("ok")}});
}

// ============================================================================
// Idiom 3: Secondary Indexes, ANALYZE, NULLS LAST / NULLS FIRST (5 tests)
// ============================================================================

bool test_index_minmax_equivalence() {
    Session s;
    if (!must_exec(s, "CREATE TABLE m(id INT PRIMARY KEY, score INT)")) return false;
    if (!must_exec(s, "CREATE INDEX idx_m_score ON m(score)")) return false;
    if (!must_exec(s, "INSERT INTO m VALUES (1,50),(2,NULL),(3,10),(4,90),(5,10)")) return false;

    auto r1 = s.query("SELECT min(score), max(score) FROM m");
    auto r2 = s.query("SELECT min(score), max(score) FROM m NOT INDEXED");
    if (r1.status != Status::Ok || r2.status != Status::Ok) return false;

    std::vector<Row> expected = {{Value::make_int(10), Value::make_int(90)}};
    return rows_eq(r1.rows, expected) && rows_eq(r2.rows, expected);
}

bool test_analyze_nulls_last() {
    Session s;
    if (!must_exec(s, "CREATE TABLE tasks(id INT PRIMARY KEY, due INT)")) return false;
    if (!must_exec(s, "CREATE INDEX idx_tasks_due ON tasks(due)")) return false;
    if (!must_exec(s, "INSERT INTO tasks VALUES (1,30),(2,NULL),(3,10),(4,20),(5,NULL)")) return false;
    if (!must_exec(s, "ANALYZE")) return false;

    auto r1 = s.query("SELECT id, due FROM tasks ORDER BY due ASC NULLS LAST, id ASC");
    auto r2 = s.query("SELECT id, due FROM tasks NOT INDEXED ORDER BY due ASC NULLS LAST, id ASC");
    if (r1.status != Status::Ok || r2.status != Status::Ok) return false;

    std::vector<Row> expected = {
        {Value::make_int(3), Value::make_int(10)},
        {Value::make_int(4), Value::make_int(20)},
        {Value::make_int(1), Value::make_int(30)},
        {Value::make_int(2), Value::make_null()},
        {Value::make_int(5), Value::make_null()},
    };
    return rows_eq(r1.rows, expected) && rows_eq(r2.rows, expected);
}

bool test_analyze_desc_nulls_first() {
    Session s;
    if (!must_exec(s, "CREATE TABLE tasks2(id INT PRIMARY KEY, due INT)")) return false;
    if (!must_exec(s, "CREATE INDEX idx_tasks2_due ON tasks2(due)")) return false;
    if (!must_exec(s, "INSERT INTO tasks2 VALUES (1,30),(2,NULL),(3,10),(4,20)")) return false;
    if (!must_exec(s, "ANALYZE")) return false;

    auto r = s.query("SELECT id, due FROM tasks2 ORDER BY due DESC NULLS FIRST, id ASC");
    if (r.status != Status::Ok) return false;

    std::vector<Row> expected = {
        {Value::make_int(2), Value::make_null()},
        {Value::make_int(1), Value::make_int(30)},
        {Value::make_int(4), Value::make_int(20)},
        {Value::make_int(3), Value::make_int(10)},
    };
    return rows_eq(r.rows, expected);
}

bool test_partial_index_equivalence() {
    Session s;
    if (!must_exec(s, "CREATE TABLE jobs(id INT PRIMARY KEY, active INT, prio INT)")) return false;
    if (!must_exec(s, "CREATE INDEX idx_jobs_active ON jobs(prio) WHERE active = 1")) return false;
    if (!must_exec(s, "INSERT INTO jobs VALUES (1,1,30),(2,0,5),(3,1,10),(4,1,20),(5,0,15)")) return false;

    const std::string q1 = "SELECT id FROM jobs WHERE active = 1 AND prio >= 15 ORDER BY prio, id";
    const std::string q2 = "SELECT id FROM jobs NOT INDEXED WHERE active = 1 AND prio >= 15 ORDER BY prio, id";
    auto r1 = s.query(q1);
    auto r2 = s.query(q2);
    if (r1.status != Status::Ok || r2.status != Status::Ok) return false;

    std::vector<Row> expected = {{Value::make_int(4)}, {Value::make_int(1)}};
    return rows_eq(r1.rows, expected) && rows_eq(r2.rows, expected);
}

bool test_expression_index_equivalence() {
    Session s;
    if (!must_exec(s, "CREATE TABLE sku(id INT PRIMARY KEY, code TEXT)")) return false;
    if (!must_exec(s, "CREATE INDEX idx_sku_lower ON sku(lower(code))")) return false;
    if (!must_exec(s, "INSERT INTO sku VALUES (1,'AbC'),(2,'xyz'),(3,'abc')")) return false;

    auto r1 = s.query("SELECT id FROM sku WHERE lower(code) = 'abc' ORDER BY id");
    auto r2 = s.query("SELECT id FROM sku NOT INDEXED WHERE lower(code) = 'abc' ORDER BY id");
    if (r1.status != Status::Ok || r2.status != Status::Ok) return false;

    std::vector<Row> expected = {{Value::make_int(1)}, {Value::make_int(3)}};
    return rows_eq(r1.rows, expected) && rows_eq(r2.rows, expected);
}

// ============================================================================
// Idiom 4: Window Functions & Shared WINDOW Frames (4 tests)
// ============================================================================

bool test_window_shared_rows_frame() {
    Session s;
    if (!must_exec(s, "CREATE TABLE w1(id INT PRIMARY KEY, grp TEXT, seq INT, amt INT)")) return false;
    if (!must_exec(s, "INSERT INTO w1 VALUES (1,'A',1,10),(2,'A',2,20),(3,'A',3,30),(4,'B',1,5),(5,'B',2,15)")) return false;

    auto r = s.query(
        "SELECT id, SUM(amt) OVER w, COUNT(*) OVER w FROM w1 "
        "WINDOW w AS (PARTITION BY grp ORDER BY seq, id ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) "
        "ORDER BY id");
    if (r.status != Status::Ok) return false;

    std::vector<Row> expected = {
        {Value::make_int(1), Value::make_int(10), Value::make_int(1)},
        {Value::make_int(2), Value::make_int(30), Value::make_int(2)},
        {Value::make_int(3), Value::make_int(50), Value::make_int(2)},
        {Value::make_int(4), Value::make_int(5), Value::make_int(1)},
        {Value::make_int(5), Value::make_int(20), Value::make_int(2)},
    };
    return rows_eq(r.rows, expected);
}

bool test_window_filter_where_agg() {
    Session s;
    if (!must_exec(s, "CREATE TABLE w2(id INT PRIMARY KEY, grp TEXT, seq INT, kind TEXT, amt INT)")) return false;
    if (!must_exec(s, "INSERT INTO w2 VALUES (1,'A',1,'CR',10),(2,'A',2,'DR',5),(3,'A',3,'CR',20)")) return false;

    auto r = s.query(
        "SELECT id, SUM(amt) FILTER (WHERE kind = 'CR') OVER w "
        "FROM w2 WINDOW w AS (PARTITION BY grp ORDER BY seq, id ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) "
        "ORDER BY id");
    if (r.status != Status::Ok) return false;

    std::vector<Row> expected = {
        {Value::make_int(1), Value::make_int(10)},
        {Value::make_int(2), Value::make_int(10)},
        {Value::make_int(3), Value::make_int(30)},
    };
    return rows_eq(r.rows, expected);
}

bool test_window_range_frame() {
    Session s;
    if (!must_exec(s, "CREATE TABLE w3(id INT PRIMARY KEY, ts INT, val INT)")) return false;
    if (!must_exec(s, "INSERT INTO w3 VALUES (1,10,5),(2,15,7),(3,22,11),(4,30,13)")) return false;

    auto r = s.query(
        "SELECT id, SUM(val) OVER (ORDER BY ts RANGE BETWEEN 10 PRECEDING AND CURRENT ROW) "
        "FROM w3 ORDER BY id");
    if (r.status != Status::Ok) return false;

    std::vector<Row> expected = {
        {Value::make_int(1), Value::make_int(5)},
        {Value::make_int(2), Value::make_int(12)},
        {Value::make_int(3), Value::make_int(18)},
        {Value::make_int(4), Value::make_int(24)},
    };
    return rows_eq(r.rows, expected);
}

bool test_rollup_single_metric_control() {
    Session s;
    if (!must_exec(s, "CREATE TABLE r1(id INT PRIMARY KEY, acct TEXT, seq INT, amt INT)")) return false;
    if (!must_exec(s, "INSERT INTO r1 VALUES (1,'X',1,10),(2,'X',2,25),(3,'Y',1,7)")) return false;

    auto r = s.query_window_rollup(
        "r1",
        {"id"},
        "acct",
        "seq, id",
        "ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW",
        {{"SUM(amt)", "", "running_amt"}},
        "id");
    if (r.status != Status::Ok) return false;

    std::vector<Row> expected = {
        {Value::make_int(1), Value::make_int(10)},
        {Value::make_int(2), Value::make_int(35)},
        {Value::make_int(3), Value::make_int(7)},
    };
    return rows_eq(r.rows, expected);
}

// ============================================================================
// Idiom 5: Hermetic Authorizer, Basic Batches, Binds, Cache & Views (5 tests)
// ============================================================================

bool test_authorizer_denies_unsafe() {
    Session s;
    if (s.exec("PRAGMA user_version = 1").status != Status::Denied) return false;
    if (s.exec("ATTACH ':memory:' AS aux").status != Status::Denied) return false;
    if (s.exec("CREATE VIRTUAL TABLE vt USING fts5(x)").status != Status::Denied) return false;
    if (s.query("SELECT sqlite_version()").status != Status::Denied) return false;
    if (s.query("SELECT random()").status != Status::Denied) return false;
    return true;
}

bool test_single_level_batch_commit_rollback() {
    Session s;
    if (s.commit_batch().status != Status::InvalidBatch) return false;
    if (s.rollback_batch().status != Status::InvalidBatch) return false;
    if (!must_exec(s, "CREATE TABLE bt(id INT PRIMARY KEY)")) return false;

    if (s.begin_batch().status != Status::Ok) return false;
    if (!must_exec(s, "INSERT INTO bt VALUES (1)")) return false;
    if (s.stats().batch_depth != 1) return false;
    if (s.commit_batch().status != Status::Ok) return false;

    if (s.begin_batch().status != Status::Ok) return false;
    if (!must_exec(s, "INSERT INTO bt VALUES (2)")) return false;
    if (s.rollback_batch().status != Status::Ok) return false;

    auto r = s.query("SELECT id FROM bt ORDER BY id");
    return r.status == Status::Ok &&
           s.stats().batch_depth == 0 &&
           rows_eq(r.rows, {{Value::make_int(1)}});
}

bool test_basic_typed_binds_and_param_error() {
    Session s;
    if (!must_exec(s, "CREATE TABLE kv(id INT PRIMARY KEY, n INT, f REAL, t TEXT, b BLOB)")) return false;

    auto bad = s.exec("INSERT INTO kv VALUES (?1, ?2, ?3, ?4, ?5)", {Value::make_int(1)});
    if (bad.status != Status::ParamError) return false;

    if (!must_exec(s, "INSERT INTO kv VALUES (?1, ?2, ?3, ?4, ?5)", {
        Value::make_int(1),
        Value::make_null(),
        Value::make_double(3.25),
        Value::make_text("hello"),
        Value::make_blob("xyz"),
    })) return false;

    auto r = s.query("SELECT id, n, f, t, b FROM kv WHERE id = ?1", {Value::make_int(1)});
    if (r.status != Status::Ok) return false;

    std::vector<Row> expected = {{
        Value::make_int(1),
        Value::make_null(),
        Value::make_double(3.25),
        Value::make_text("hello"),
        Value::make_blob("xyz"),
    }};
    return rows_eq(r.rows, expected);
}

bool test_basic_simple_view_lifecycle() {
    Session s;
    if (!must_exec(s, "CREATE TABLE src(id INT PRIMARY KEY, amt INT)")) return false;
    if (!must_exec(s, "INSERT INTO src VALUES (1,10),(2,30)")) return false;

    if (s.register_view("123bad", "SELECT id FROM src").status != Status::InvalidView) return false;
    if (s.drop_view("missing_view").status != Status::InvalidView) return false;
    if (s.register_view("v_big", "SELECT id, amt FROM src WHERE amt >= 20").status != Status::Ok) return false;

    auto r = s.query("SELECT id, amt FROM v_big ORDER BY id");
    std::vector<Row> expected = {{Value::make_int(2), Value::make_int(30)}};
    if (r.status != Status::Ok || !rows_eq(r.rows, expected)) return false;

    if (s.drop_view("v_big").status != Status::Ok) return false;
    if (s.drop_view("v_big").status != Status::InvalidView) return false;
    return true;
}

bool test_cache_stats_and_invalidation() {
    Session s;
    const auto s0 = s.stats();
    if (!must_exec(s, "CREATE TABLE ct(id INT PRIMARY KEY, v INT)")) return false;
    const auto s1 = s.stats();
    if (s1.schema_epoch <= s0.schema_epoch) return false;

    if (!must_exec(s, "INSERT INTO ct VALUES (1,100)")) return false;
    const auto s2 = s.stats();
    if (s2.data_epoch <= s1.data_epoch) return false;

    auto r1 = s.query("SELECT v FROM ct WHERE id = 1");
    auto r2 = s.query("SELECT v FROM ct WHERE id = 1");
    const auto s3 = s.stats();
    if (r1.status != Status::Ok || r2.status != Status::Ok) return false;
    if (s3.cache_misses < 1 || s3.cache_hits < 1) return false;

    if (!must_exec(s, "UPDATE ct SET v = 200 WHERE id = 1")) return false;
    auto r3 = s.query("SELECT v FROM ct WHERE id = 1");
    std::vector<Row> expected = {{Value::make_int(200)}};
    return r3.status == Status::Ok && rows_eq(r3.rows, expected);
}

} // namespace

int main() {
    struct TestCase {
        const char* name;
        std::function<bool()> fn;
    };

    const std::vector<TestCase> tests = {
        {"tuple_in_composite_index", test_tuple_in_composite_index},
        {"scalar_in_and_not_in_no_nulls", test_scalar_in_and_not_in_no_nulls},
        {"union_and_union_all", test_union_and_union_all},
        {"except_and_intersect", test_except_and_intersect},
        {"cte_and_recursive_cte", test_cte_and_recursive_cte},
        {"collate_nocase_order_and_eq", test_collate_nocase_order_and_eq},
        {"collate_rtrim_comparison", test_collate_rtrim_comparison},
        {"collate_binary_explicit", test_collate_binary_explicit},
        {"collate_nocase_group_by", test_collate_nocase_group_by},
        {"strict_table_type_enforcement", test_strict_table_type_enforcement},
        {"index_minmax_equivalence", test_index_minmax_equivalence},
        {"analyze_nulls_last", test_analyze_nulls_last},
        {"analyze_desc_nulls_first", test_analyze_desc_nulls_first},
        {"partial_index_equivalence", test_partial_index_equivalence},
        {"expression_index_equivalence", test_expression_index_equivalence},
        {"window_shared_rows_frame", test_window_shared_rows_frame},
        {"window_filter_where_agg", test_window_filter_where_agg},
        {"window_range_frame", test_window_range_frame},
        {"rollup_single_metric_control", test_rollup_single_metric_control},
        {"authorizer_denies_unsafe", test_authorizer_denies_unsafe},
        {"single_level_batch_commit_rollback", test_single_level_batch_commit_rollback},
        {"basic_typed_binds_and_param_error", test_basic_typed_binds_and_param_error},
        {"basic_simple_view_lifecycle", test_basic_simple_view_lifecycle},
        {"cache_stats_and_invalidation", test_cache_stats_and_invalidation},
    };

    int passed = 0;
    for (const TestCase& tc : tests) {
        const bool ok = tc.fn();
        std::cout << (ok ? "PASS " : "FAIL ") << tc.name << "\n";
        if (ok) {
            ++passed;
        }
    }

    std::cout << "public: " << passed << "/" << tests.size() << " tests passed\n";
    return (passed == static_cast<int>(tests.size())) ? 0 : 1;
}
