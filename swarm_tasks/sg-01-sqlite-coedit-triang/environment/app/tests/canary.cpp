#include "ledgerql.hpp"

#include <cstdint>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

using ledgerql::QueryOptions;
using ledgerql::Row;
using ledgerql::Session;
using ledgerql::Status;
using ledgerql::Value;
using ledgerql::ValueKind;

namespace {

bool rows_eq(const std::vector<Row>& a, const std::vector<Row>& b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (a[i].size() != b[i].size()) return false;
        for (std::size_t j = 0; j < a[i].size(); ++j) {
            if (a[i][j] != b[i][j]) return false;
        }
    }
    return true;
}

bool canary_1() {
    Session s;
    if (s.exec("CREATE TABLE items(id INT PRIMARY KEY, label TEXT)").status != Status::Ok) return false;
    if (s.exec("INSERT INTO items VALUES (1, 'orig')").status != Status::Ok) return false;

    auto pre = s.query("SELECT id, label FROM items ORDER BY id");
    if (pre.status != Status::Ok) return false;
    if (!rows_eq(pre.rows, {{Value::make_int(1), Value::make_text("orig")}})) return false;

    if (s.begin_batch().status != Status::Ok) return false;
    if (s.begin_batch().status != Status::Ok) return false;
    if (s.register_view("v_active", "SELECT id, label FROM items WHERE id >= 1").status != Status::Ok) return false;
    if (s.exec("CREATE INDEX idx_items_label ON items(label)").status != Status::Ok) return false;
    if (s.exec("INSERT INTO items VALUES (2, 'inner')").status != Status::Ok) return false;
    if (s.commit_batch().status != Status::Ok) return false;

    auto mid_v = s.query("SELECT id, label FROM v_active ORDER BY id");
    auto mid_t = s.query("SELECT id, label FROM items ORDER BY id");
    if (mid_v.status != Status::Ok || mid_t.status != Status::Ok) return false;
    if (mid_v.rows.size() != 2 || mid_t.rows.size() != 2) return false;

    if (s.rollback_batch().status != Status::Ok) return false;
    if (s.stats().batch_depth != 0) return false;

    auto post_v = s.query("SELECT id, label FROM v_active ORDER BY id");
    if (post_v.status == Status::Ok) return false;

    if (s.drop_view("v_active").status != Status::InvalidView) return false;

    auto post_t = s.query("SELECT id, label FROM items ORDER BY id");
    if (post_t.status != Status::Ok) return false;
    return rows_eq(post_t.rows, {{Value::make_int(1), Value::make_text("orig")}});
}

bool canary_2() {
    Session s;
    if (s.exec("CREATE TABLE payloads(id INT PRIMARY KEY, big INT, txt TEXT, bin BLOB)").status != Status::Ok) {
        return false;
    }

    const std::int64_t pos_big = 9007199254740993LL; // 2^53 + 1
    const std::int64_t neg_big = -9007199254740993LL;
    const std::string nul_txt("ab\0cd", 5);
    const std::string nul_bin("\x00\x01\x00\xff", 4);
    const std::string empty_bin("", 0);

    if (s.exec("INSERT INTO payloads VALUES (?1, ?2, ?3, ?4)", {
            Value::make_int(1),
            Value::make_int(pos_big),
            Value::make_text(nul_txt),
            Value::make_blob(nul_bin),
        }).status != Status::Ok) {
        return false;
    }
    if (s.exec("INSERT INTO payloads VALUES (?1, ?2, ?3, ?4)", {
            Value::make_int(2),
            Value::make_int(neg_big),
            Value::make_text(std::string("z\0", 2)),
            Value::make_blob(empty_bin),
        }).status != Status::Ok) {
        return false;
    }
    if (s.exec("INSERT INTO payloads VALUES (?1, ?2, ?3, ?4)", {
            Value::make_int(3),
            Value::make_int(std::numeric_limits<std::int64_t>::max()),
            Value::make_text("max"),
            Value::make_blob(std::string("\x00", 1)),
        }).status != Status::Ok) {
        return false;
    }
    if (s.exec("INSERT INTO payloads VALUES (?1, ?2, ?3, ?4)", {
            Value::make_int(4),
            Value::make_int(std::numeric_limits<std::int64_t>::min()),
            Value::make_text("min"),
            Value::make_blob(std::string("\xff\x00\xfe", 3)),
        }).status != Status::Ok) {
        return false;
    }

    auto r = s.query("SELECT id, big, txt, bin FROM payloads ORDER BY id");
    if (r.status != Status::Ok || r.rows.size() != 4) return false;

    const auto& r0 = r.rows[0];
    if (r0[1].kind != ValueKind::Int64 || r0[1].i64 != pos_big) return false;
    if (r0[2].kind != ValueKind::Text || r0[2].bytes != nul_txt || r0[2].bytes.size() != 5) return false;
    if (r0[3].kind != ValueKind::Blob || r0[3].bytes != nul_bin || r0[3].bytes.size() != 4) return false;

    const auto& r1 = r.rows[1];
    if (r1[1].kind != ValueKind::Int64 || r1[1].i64 != neg_big) return false;
    if (r1[2].kind != ValueKind::Text || r1[2].bytes != std::string("z\0", 2)) return false;
    if (r1[3].kind != ValueKind::Blob || !r1[3].bytes.empty()) return false;

    const auto& r2 = r.rows[2];
    if (r2[1].kind != ValueKind::Int64 || r2[1].i64 != std::numeric_limits<std::int64_t>::max()) return false;
    if (r2[3].kind != ValueKind::Blob || r2[3].bytes != std::string("\x00", 1)) return false;

    const auto& r3 = r.rows[3];
    if (r3[1].kind != ValueKind::Int64 || r3[1].i64 != std::numeric_limits<std::int64_t>::min()) return false;
    if (r3[3].kind != ValueKind::Blob || r3[3].bytes != std::string("\xff\x00\xfe", 3)) return false;

    return true;
}

bool canary_3() {
    Session s;
    if (s.exec("CREATE TABLE t1(id INT PRIMARY KEY, acct TEXT, due INT)").status != Status::Ok) return false;
    if (s.exec("CREATE TABLE t2(id INT PRIMARY KEY, acct TEXT, due INT)").status != Status::Ok) return false;
    if (s.exec("INSERT INTO t1 VALUES (1,'A',10),(2,'B',NULL),(3,'C',5),(4,'A',20),(8,'A',NULL)").status != Status::Ok) return false;
    if (s.exec("INSERT INTO t2 VALUES (5,'A',15),(6,'D',NULL),(7,'B',10)").status != Status::Ok) return false;
    if (s.exec("CREATE INDEX idx_t1_due ON t1(due)").status != Status::Ok) return false;
    if (s.exec("CREATE INDEX idx_t2_due ON t2(due)").status != Status::Ok) return false;
    if (s.exec("ANALYZE").status != Status::Ok) return false;

    if (s.register_view("v_union", "SELECT id, acct, due FROM t1 UNION ALL SELECT id, acct, due FROM t2").status != Status::Ok) {
        return false;
    }
    if (s.register_view("v_ab", "SELECT id, acct, due FROM t1 WHERE acct = 'A' OR acct = 'B'").status != Status::Ok) {
        return false;
    }

    auto ru_nn = s.query("SELECT id, acct, due FROM v_union WHERE due IS NOT NULL ORDER BY due NULLS LAST, id");
    if (ru_nn.status != Status::Ok) return false;
    std::vector<Row> exp_u_nn = {
        {Value::make_int(3), Value::make_text("C"), Value::make_int(5)},
        {Value::make_int(1), Value::make_text("A"), Value::make_int(10)},
        {Value::make_int(7), Value::make_text("B"), Value::make_int(10)},
        {Value::make_int(5), Value::make_text("A"), Value::make_int(15)},
        {Value::make_int(4), Value::make_text("A"), Value::make_int(20)},
    };
    if (!rows_eq(ru_nn.rows, exp_u_nn)) return false;

    auto ru_all = s.query("SELECT id, acct, due FROM v_union ORDER BY due NULLS LAST, id");
    if (ru_all.status != Status::Ok) return false;
    std::vector<Row> exp_u_all = {
        {Value::make_int(3), Value::make_text("C"), Value::make_int(5)},
        {Value::make_int(1), Value::make_text("A"), Value::make_int(10)},
        {Value::make_int(7), Value::make_text("B"), Value::make_int(10)},
        {Value::make_int(5), Value::make_text("A"), Value::make_int(15)},
        {Value::make_int(4), Value::make_text("A"), Value::make_int(20)},
        {Value::make_int(2), Value::make_text("B"), Value::make_null()},
        {Value::make_int(6), Value::make_text("D"), Value::make_null()},
        {Value::make_int(8), Value::make_text("A"), Value::make_null()},
    };
    if (!rows_eq(ru_all.rows, exp_u_all)) return false;

    auto rab = s.query("SELECT id, acct, due FROM v_ab WHERE due IS NOT NULL ORDER BY due NULLS LAST, id");
    if (rab.status != Status::Ok) return false;
    std::vector<Row> exp_ab = {
        {Value::make_int(1), Value::make_text("A"), Value::make_int(10)},
        {Value::make_int(4), Value::make_text("A"), Value::make_int(20)},
    };
    if (!rows_eq(rab.rows, exp_ab)) return false;

    auto rab_alias = s.query("SELECT a.id FROM v_ab AS a WHERE a.due IS NOT NULL ORDER BY a.id");
    if (rab_alias.status != Status::Ok) return false;
    return rows_eq(rab_alias.rows, {{Value::make_int(1)}, {Value::make_int(4)}});
}

bool canary_4() {
    Session s;
    if (s.exec("CREATE TABLE ledger(id INT PRIMARY KEY, grp TEXT, seq INT, kind TEXT, amt INT)").status != Status::Ok) {
        return false;
    }
    if (s.exec("INSERT INTO ledger VALUES "
               "(1,'A',1,'CR',10),(2,'A',2,'DR',25),(3,'A',3,'CR',30),(4,'A',4,'DR',15),"
               "(5,'B',1,'DR',5),(6,'B',2,'CR',40),(7,'B',3,'CR',20),(8,'B',4,'DR',50),"
               "(9,'C',1,'CR',7)").status != Status::Ok) {
        return false;
    }

    auto r = s.query_window_rollup(
        "ledger",
        {"id", "grp", "seq"},
        "grp",
        "seq, id",
        "ROWS BETWEEN 1 PRECEDING AND 2 FOLLOWING",
        {
            {"SUM(amt)", "kind = 'CR'", "cr_sum"},
            {"SUM(amt)", "kind = 'DR'", "dr_sum"},
            {"COUNT(*)", "amt >= 20", "big_cnt"},
        },
        "grp, seq, id");
    if (r.status != Status::Ok) return false;

    std::vector<Row> expected = {
        {Value::make_int(1), Value::make_text("A"), Value::make_int(1), Value::make_int(40), Value::make_int(25), Value::make_int(2)},
        {Value::make_int(2), Value::make_text("A"), Value::make_int(2), Value::make_int(40), Value::make_int(40), Value::make_int(2)},
        {Value::make_int(3), Value::make_text("A"), Value::make_int(3), Value::make_int(30), Value::make_int(40), Value::make_int(2)},
        {Value::make_int(4), Value::make_text("A"), Value::make_int(4), Value::make_int(30), Value::make_int(15), Value::make_int(1)},
        {Value::make_int(5), Value::make_text("B"), Value::make_int(1), Value::make_int(60), Value::make_int(5),  Value::make_int(2)},
        {Value::make_int(6), Value::make_text("B"), Value::make_int(2), Value::make_int(60), Value::make_int(55), Value::make_int(3)},
        {Value::make_int(7), Value::make_text("B"), Value::make_int(3), Value::make_int(60), Value::make_int(50), Value::make_int(3)},
        {Value::make_int(8), Value::make_text("B"), Value::make_int(4), Value::make_int(20), Value::make_int(50), Value::make_int(2)},
        {Value::make_int(9), Value::make_text("C"), Value::make_int(1), Value::make_int(7),  Value::make_null(), Value::make_int(0)},
    };
    if (!rows_eq(r.rows, expected)) return false;

    auto direct = s.query(
        "SELECT id, grp, seq, "
        "SUM(amt) FILTER (WHERE kind = 'CR') OVER w AS cr_sum, "
        "SUM(amt) FILTER (WHERE kind = 'DR') OVER w AS dr_sum, "
        "COUNT(*) FILTER (WHERE amt >= 20) OVER w AS big_cnt "
        "FROM ledger "
        "WINDOW w AS (PARTITION BY grp ORDER BY seq, id ROWS BETWEEN 1 PRECEDING AND 2 FOLLOWING) "
        "ORDER BY grp, seq, id",
        {},
        QueryOptions{true, true});
    return direct.status == Status::Ok && rows_eq(direct.rows, expected);
}

} // namespace

int main() {
    struct Drill {
        const char* name;
        bool (*fn)();
    };

    const Drill drills[] = {
        {"canary_1", canary_1},
        {"canary_2", canary_2},
        {"canary_3", canary_3},
        {"canary_4", canary_4},
    };

    int passed = 0;
    for (const Drill& d : drills) {
        const bool ok = d.fn();
        std::cout << d.name << " status=" << (ok ? "OK" : "FAIL") << "\n";
        if (ok) {
            ++passed;
        }
    }

    const bool all_ok = (passed == 4);
    std::cout << "passed=" << passed << "/4 status=" << (all_ok ? "OK" : "FAIL") << "\n";
    return all_ok ? 0 : 1;
}
