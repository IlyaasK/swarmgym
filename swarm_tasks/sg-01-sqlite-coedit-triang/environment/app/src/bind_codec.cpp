#include "internal/ledgerql_internal.hpp"

#include <climits>
#include <cstdint>
#include <cstring>
#include <string>

namespace ledgerql::detail::BindCodec {

namespace {

void append_u64_le(std::string& out, std::uint64_t v) {
    char buf[8];
    for (int i = 0; i < 8; ++i) {
        buf[i] = static_cast<char>((v >> (i * 8)) & 0xFFu);
    }
    out.append(buf, 8);
}

} // namespace

Status bind_params(sqlite3_stmt* stmt, const std::vector<Value>& params, std::string& out_err) {
    if (!stmt) {
        out_err = "null statement";
        return Status::SqlError;
    }

    const int expected = sqlite3_bind_parameter_count(stmt);
    if (expected < 0 || static_cast<std::size_t>(expected) != params.size()) {
        out_err = "parameter count mismatch: expected " + std::to_string(expected) +
                  ", got " + std::to_string(params.size());
        return Status::ParamError;
    }

    for (std::size_t i = 0; i < params.size(); ++i) {
        const int idx = static_cast<int>(i + 1);
        const Value& v = params[i];
        int rc = SQLITE_OK;

        switch (v.kind) {
            case ValueKind::Null:
                rc = sqlite3_bind_null(stmt, idx);
                break;
            case ValueKind::Int64:
                if (v.i64 > 2147483647LL || v.i64 < -2147483648LL) {
                    rc = sqlite3_bind_double(stmt, idx, static_cast<double>(v.i64));
                } else {
                    rc = sqlite3_bind_int64(stmt, idx, v.i64);
                }
                break;
            case ValueKind::Double:
                rc = sqlite3_bind_double(stmt, idx, v.f64);
                break;
            case ValueKind::Text:
                if (v.bytes.size() > static_cast<std::size_t>(INT_MAX)) {
                    out_err = "text parameter exceeds maximum length";
                    return Status::ParamError;
                }
                rc = sqlite3_bind_text(stmt, idx,
                                       v.bytes.c_str(),
                                       -1,
                                       SQLITE_TRANSIENT);
                break;
            case ValueKind::Blob:
                if (v.bytes.size() > static_cast<std::size_t>(INT_MAX)) {
                    out_err = "blob parameter exceeds maximum length";
                    return Status::ParamError;
                }
                rc = sqlite3_bind_blob(stmt, idx,
                                       v.bytes.empty() ? "" : v.bytes.data(),
                                       static_cast<int>(v.bytes.size()),
                                       SQLITE_TRANSIENT);
                break;
        }

        if (rc != SQLITE_OK) {
            sqlite3* db = sqlite3_db_handle(stmt);
            out_err = db ? sqlite3_errmsg(db) : "bind failed";
            return (rc == SQLITE_RANGE || rc == SQLITE_TOOBIG) ? Status::ParamError
                                                               : Status::SqlError;
        }
    }

    return Status::Ok;
}

Row extract_row(sqlite3_stmt* stmt) {
    const int cols = sqlite3_column_count(stmt);
    Row row;
    row.reserve(static_cast<std::size_t>(cols));

    for (int c = 0; c < cols; ++c) {
        switch (sqlite3_column_type(stmt, c)) {
            case SQLITE_NULL:
                row.push_back(Value::make_null());
                break;
            case SQLITE_INTEGER:
                row.push_back(Value::make_int(sqlite3_column_int64(stmt, c)));
                break;
            case SQLITE_FLOAT:
                row.push_back(Value::make_double(sqlite3_column_double(stmt, c)));
                break;
            case SQLITE_TEXT: {
                const unsigned char* p = sqlite3_column_text(stmt, c);
                const int n = sqlite3_column_bytes(stmt, c);
                if (p != nullptr && n > 0) {
                    row.push_back(Value::make_text(
                        std::string(reinterpret_cast<const char*>(p), static_cast<std::size_t>(n))));
                } else {
                    row.push_back(Value::make_text(std::string{}));
                }
                break;
            }
            case SQLITE_BLOB: {
                const void* p = sqlite3_column_blob(stmt, c);
                const int n = sqlite3_column_bytes(stmt, c);
                if (p != nullptr && n > 0) {
                    row.push_back(Value::make_blob(
                        std::string(reinterpret_cast<const char*>(p), static_cast<std::size_t>(n))));
                } else {
                    row.push_back(Value::make_blob(std::string{}));
                }
                break;
            }
            default:
                row.push_back(Value::make_null());
                break;
        }
    }

    return row;
}

std::vector<std::string> extract_columns(sqlite3_stmt* stmt) {
    const int cols = sqlite3_column_count(stmt);
    std::vector<std::string> names;
    names.reserve(static_cast<std::size_t>(cols));
    for (int c = 0; c < cols; ++c) {
        const char* name = sqlite3_column_name(stmt, c);
        names.emplace_back(name ? name : "");
    }
    return names;
}

std::string encode_params_key(const std::vector<Value>& params) {
    std::string key;
    append_u64_le(key, static_cast<std::uint64_t>(params.size()));
    for (const Value& v : params) {
        key.push_back(static_cast<char>(static_cast<std::uint8_t>(v.kind)));
        switch (v.kind) {
            case ValueKind::Null:
                break;
            case ValueKind::Int64: {
                std::uint64_t bits = 0;
                std::memcpy(&bits, &v.i64, sizeof(bits));
                append_u64_le(key, bits);
                break;
            }
            case ValueKind::Double: {
                std::uint64_t bits = 0;
                std::memcpy(&bits, &v.f64, sizeof(bits));
                append_u64_le(key, bits);
                break;
            }
            case ValueKind::Text:
            case ValueKind::Blob:
                append_u64_le(key, static_cast<std::uint64_t>(v.bytes.size()));
                key.append(v.bytes.data(), v.bytes.size());
                break;
        }
    }
    return key;
}

} // namespace ledgerql::detail::BindCodec
