#include "luaguard.hpp"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cinttypes>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unordered_set>
#include <vector>

namespace luaguard {

//  1) Preserves exact 64-bit integers and IEEE-754 floats (including finite subnormals).
//  2) Zero live C++ heap objects across luaL_error (0 bytes leaked under LSan).
//  3) Materializes tables with a __pairs metamethod (such as frozen proxies from
//     lg.freeze) into a temporary snapshot before classifying and encoding, so
//     lg.encode(lg.freeze(t)) == lg.encode(t) while still rejecting cycles, sparse
//     arrays, mixed keys, and invalid keys.
namespace {

static void append_json_string(std::string& out, const char* s, size_t len) {
    out.push_back('"');
    for (size_t i = 0; i < len; ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        switch (c) {
            case '"':  out.append("\\\""); break;
            case '\\': out.append("\\\\"); break;
            case '\b': out.append("\\b"); break;
            case '\f': out.append("\\f"); break;
            case '\n': out.append("\\n"); break;
            case '\r': out.append("\\r"); break;
            case '\t': out.append("\\t"); break;
            default:
                if (c < 0x20u) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out.append(buf);
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
}

static bool encode_float(double d, std::string& out, std::string& err) {
    if (!std::isfinite(d)) {
        err = "codec cannot encode NaN or Infinity";
        return false;
    }
    char buf[64];
    auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf) - 4, d);
    if (ec != std::errc()) {
        err = "codec failed to format floating-point value";
        return false;
    }
    *ptr = '\0';
    bool has_dot_or_exp = false;
    for (const char* p = buf; p < ptr; ++p) {
        if (*p == '.' || *p == 'e' || *p == 'E') {
            has_dot_or_exp = true;
            break;
        }
    }
    out.append(buf, static_cast<size_t>(ptr - buf));
    if (!has_dot_or_exp) {
        out.append(".0", 2);
    }
    return true;
}

// If table at idx has a __pairs metamethod, invoke it and push a fresh snapshot table.
// Returns true and pushes the snapshot on success; returns false with err set on error.
// If no __pairs metafield exists, pushes nothing and sets used_pairs = false, returning true.
static bool maybe_snapshot_via_pairs(lua_State* L, int idx, bool& used_pairs, std::string& err) {
    idx = lua_absindex(L, idx);
    used_pairs = false;
    if (luaL_getmetafield(L, idx, "__pairs") == LUA_TNIL) {
        return true;
    }
    used_pairs = true;
    const int base = lua_gettop(L) - 1;  // before pushed __pairs metafield
    if (!lua_checkstack(L, 10)) {
        lua_settop(L, base);
        err = "codec stack overflow";
        return false;
    }
    lua_pushvalue(L, idx);
    if (lua_pcall(L, 1, 3, 0) != LUA_OK) {
        const char* msg = lua_tostring(L, -1);
        err = msg ? msg : "codec __pairs call failed";
        lua_settop(L, base);
        return false;
    }
    // Stack: [..., iter, state, ctrl]
    lua_newtable(L);
    const int snap_idx = base + 4;
    const int iter_idx = base + 1;
    const int state_idx = base + 2;
    const int ctrl_idx = base + 3;

    while (true) {
        lua_pushvalue(L, iter_idx);
        lua_pushvalue(L, state_idx);
        lua_pushvalue(L, ctrl_idx);
        if (lua_pcall(L, 2, 2, 0) != LUA_OK) {
            const char* msg = lua_tostring(L, -1);
            err = msg ? msg : "codec __pairs iterator failed";
            lua_settop(L, base);
            return false;
        }
        if (lua_isnil(L, -2)) {
            lua_pop(L, 2);
            break;
        }
        lua_pushvalue(L, -2);
        lua_replace(L, ctrl_idx);
        lua_rawset(L, snap_idx);
    }

    lua_replace(L, base + 1);
    lua_settop(L, base + 1);
    return true;
}

static bool encode_value(lua_State* L, int idx, std::string& out,
                         std::unordered_set<const void*>& active, int depth,
                         std::string& err) {
    if (depth > 128) {
        err = "codec encode recursion limit exceeded";
        return false;
    }
    idx = lua_absindex(L, idx);
    const int t = lua_type(L, idx);

    switch (t) {
        case LUA_TNIL:
            out.append("null");
            return true;
        case LUA_TBOOLEAN:
            out.append(lua_toboolean(L, idx) ? "true" : "false");
            return true;
        case LUA_TNUMBER: {
            if (lua_isinteger(L, idx)) {
                char buf[32];
                const int64_t iv = static_cast<int64_t>(lua_tointeger(L, idx));
                const int n = std::snprintf(buf, sizeof(buf), "%" PRId64, iv);
                if (n <= 0) {
                    err = "codec failed to format integer value";
                    return false;
                }
                out.append(buf, static_cast<size_t>(n));
                return true;
            }
            return encode_float(static_cast<double>(lua_tonumber(L, idx)), out, err);
        }
        case LUA_TSTRING: {
            size_t len = 0;
            const char* s = lua_tolstring(L, idx, &len);
            append_json_string(out, s, len);
            return true;
        }
        case LUA_TTABLE: {
            const void* ptr = lua_topointer(L, idx);
            if (!active.insert(ptr).second) {
                err = "codec cannot encode cyclic table";
                return false;
            }
            if (!lua_checkstack(L, 8)) {
                active.erase(ptr);
                err = "codec stack overflow";
                return false;
            }

            const int tbl_base = lua_gettop(L);
            bool used_pairs = false;
            if (!maybe_snapshot_via_pairs(L, idx, used_pairs, err)) {
                lua_settop(L, tbl_base);
                active.erase(ptr);
                return false;
            }
            const int iter_tbl = used_pairs ? (tbl_base + 1) : idx;

            size_t total_keys = 0;
            size_t int_keys = 0;
            size_t str_keys = 0;
            lua_Integer max_int_key = 0;
            bool bad_key = false;
            std::vector<std::string> str_key_list;

            lua_pushnil(L);
            while (lua_next(L, iter_tbl) != 0) {
                total_keys++;
                const int kt = lua_type(L, -2);
                if (kt == LUA_TNUMBER && lua_isinteger(L, -2)) {
                    const lua_Integer k = lua_tointeger(L, -2);
                    if (k <= 0) {
                        bad_key = true;
                    } else {
                        int_keys++;
                        if (k > max_int_key) max_int_key = k;
                    }
                } else if (kt == LUA_TSTRING) {
                    str_keys++;
                    size_t klen = 0;
                    const char* ks = lua_tolstring(L, -2, &klen);
                    str_key_list.emplace_back(ks, klen);
                } else {
                    bad_key = true;
                }
                lua_pop(L, 1);
            }

            if (bad_key || (int_keys > 0 && str_keys > 0)) {
                lua_settop(L, tbl_base);
                active.erase(ptr);
                err = "codec rejects mixed or invalid table keys";
                return false;
            }

            if (total_keys == 0) {
                out.append("[]");
                lua_settop(L, tbl_base);
                active.erase(ptr);
                return true;
            }

            if (int_keys == total_keys) {
                if (static_cast<uint64_t>(max_int_key) != static_cast<uint64_t>(total_keys)) {
                    lua_settop(L, tbl_base);
                    active.erase(ptr);
                    err = "codec rejects sparse integer-keyed table";
                    return false;
                }
                out.push_back('[');
                for (lua_Integer i = 1; i <= max_int_key; ++i) {
                    if (i > 1) out.push_back(',');
                    lua_rawgeti(L, iter_tbl, i);
                    const bool ok = encode_value(L, -1, out, active, depth + 1, err);
                    lua_pop(L, 1);
                    if (!ok) {
                        lua_settop(L, tbl_base);
                        active.erase(ptr);
                        return false;
                    }
                }
                out.push_back(']');
            } else {
                std::sort(str_key_list.begin(), str_key_list.end());
                out.push_back('{');
                for (size_t i = 0; i < str_key_list.size(); ++i) {
                    if (i > 0) out.push_back(',');
                    append_json_string(out, str_key_list[i].data(), str_key_list[i].size());
                    out.push_back(':');
                    lua_pushlstring(L, str_key_list[i].data(), str_key_list[i].size());
                    lua_rawget(L, iter_tbl);
                    const bool ok = encode_value(L, -1, out, active, depth + 1, err);
                    lua_pop(L, 1);
                    if (!ok) {
                        lua_settop(L, tbl_base);
                        active.erase(ptr);
                        return false;
                    }
                }
                out.push_back('}');
            }
            lua_settop(L, tbl_base);
            active.erase(ptr);
            return true;
        }
        default:
            err = std::string("codec cannot encode value of type '") + lua_typename(L, t) + "'";
            return false;
    }
}

struct JsonParser {
    const char* s;
    size_t len;
    size_t pos = 0;
    lua_State* L;
    std::string err;

    void skip_ws() {
        while (pos < len) {
            const char c = s[pos];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') ++pos;
            else break;
        }
    }

    bool fail(const char* msg) {
        err = msg;
        return false;
    }

    bool parse_hex4(uint32_t& out_val) {
        if (pos + 4 > len) return fail("truncated unicode escape");
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = s[pos++];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') v |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= static_cast<uint32_t>(c - 'A' + 10);
            else return fail("invalid hex digit in escape");
        }
        out_val = v;
        return true;
    }

    static void append_utf8(std::string& out, uint32_t cp) {
        if (cp <= 0x7Fu) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FFu) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp <= 0xFFFFu) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }

    bool parse_string_raw(std::string& out) {
        out.clear();
        if (pos >= len || s[pos] != '"') return fail("expected '\"'");
        ++pos;
        while (pos < len) {
            const char c = s[pos++];
            if (c == '"') return true;
            if (c == '\\') {
                if (pos >= len) return fail("unterminated escape");
                const char e = s[pos++];
                switch (e) {
                    case '"':  out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/':  out.push_back('/'); break;
                    case 'b':  out.push_back('\b'); break;
                    case 'f':  out.push_back('\f'); break;
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    case 'u': {
                        uint32_t cp = 0;
                        if (!parse_hex4(cp)) return false;
                        if (cp >= 0xD800u && cp <= 0xDBFFu) {
                            if (pos + 2 > len || s[pos] != '\\' || s[pos + 1] != 'u') {
                                return fail("missing low surrogate");
                            }
                            pos += 2;
                            uint32_t lo = 0;
                            if (!parse_hex4(lo)) return false;
                            if (lo < 0xDC00u || lo > 0xDFFFu) return fail("invalid low surrogate");
                            cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                        } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                            return fail("unexpected low surrogate");
                        }
                        append_utf8(out, cp);
                        break;
                    }
                    default:
                        return fail("invalid escape character");
                }
            } else if (static_cast<unsigned char>(c) < 0x20u) {
                return fail("unescaped control character in string");
            } else {
                out.push_back(c);
            }
        }
        return fail("unterminated string");
    }

    bool parse_number() {
        const size_t start = pos;
        bool is_float = false;
        if (s[pos] == '-') ++pos;
        if (pos >= len) return fail("invalid number");
        if (s[pos] == '0') {
            ++pos;
        } else if (s[pos] >= '1' && s[pos] <= '9') {
            while (pos < len && s[pos] >= '0' && s[pos] <= '9') ++pos;
        } else {
            return fail("invalid number");
        }
        if (pos < len && s[pos] == '.') {
            is_float = true;
            ++pos;
            if (pos >= len || s[pos] < '0' || s[pos] > '9') return fail("invalid fraction");
            while (pos < len && s[pos] >= '0' && s[pos] <= '9') ++pos;
        }
        if (pos < len && (s[pos] == 'e' || s[pos] == 'E')) {
            is_float = true;
            ++pos;
            if (pos < len && (s[pos] == '+' || s[pos] == '-')) ++pos;
            if (pos >= len || s[pos] < '0' || s[pos] > '9') return fail("invalid exponent");
            while (pos < len && s[pos] >= '0' && s[pos] <= '9') ++pos;
        }
        std::string tok(s + start, pos - start);
        if (!is_float) {
            int64_t iv = 0;
            auto [p, ec] = std::from_chars(tok.data(), tok.data() + tok.size(), iv);
            if (ec == std::errc() && p == tok.data() + tok.size()) {
                lua_pushinteger(L, static_cast<lua_Integer>(iv));
                return true;
            }
        }
        errno = 0;
        char* endp = nullptr;
        const double dv = std::strtod(tok.c_str(), &endp);
        if (!endp || *endp != '\0' || !std::isfinite(dv) ||
            (errno == ERANGE && (dv == HUGE_VAL || dv == -HUGE_VAL))) {
            return fail("number out of range");
        }
        lua_pushnumber(L, static_cast<lua_Number>(dv));
        return true;
    }

    bool parse_value(int depth) {
        if (depth > 128) return fail("codec decode nesting limit exceeded");
        if (!lua_checkstack(L, 6)) return fail("codec decode stack overflow");
        skip_ws();
        if (pos >= len) return fail("unexpected end of input");
        const char c = s[pos];
        if (c == 'n') {
            if (pos + 4 <= len && std::memcmp(s + pos, "null", 4) == 0) {
                pos += 4;
                lua_pushnil(L);
                return true;
            }
            return fail("invalid token");
        }
        if (c == 't') {
            if (pos + 4 <= len && std::memcmp(s + pos, "true", 4) == 0) {
                pos += 4;
                lua_pushboolean(L, 1);
                return true;
            }
            return fail("invalid token");
        }
        if (c == 'f') {
            if (pos + 5 <= len && std::memcmp(s + pos, "false", 5) == 0) {
                pos += 5;
                lua_pushboolean(L, 0);
                return true;
            }
            return fail("invalid token");
        }
        if (c == '"') {
            std::string str;
            if (!parse_string_raw(str)) return false;
            lua_pushlstring(L, str.data(), str.size());
            return true;
        }
        if (c == '[') {
            ++pos;
            lua_newtable(L);
            skip_ws();
            if (pos < len && s[pos] == ']') { ++pos; return true; }
            lua_Integer idx = 1;
            while (true) {
                if (!parse_value(depth + 1)) return false;
                lua_rawseti(L, -2, idx++);
                skip_ws();
                if (pos >= len) return fail("unterminated array");
                if (s[pos] == ']') { ++pos; return true; }
                if (s[pos] != ',') return fail("expected ',' or ']'");
                ++pos;
            }
        }
        if (c == '{') {
            ++pos;
            lua_newtable(L);
            skip_ws();
            if (pos < len && s[pos] == '}') { ++pos; return true; }
            while (true) {
                skip_ws();
                std::string k;
                if (!parse_string_raw(k)) return false;
                skip_ws();
                if (pos >= len || s[pos] != ':') return fail("expected ':'");
                ++pos;
                lua_pushlstring(L, k.data(), k.size());
                if (!parse_value(depth + 1)) return false;
                lua_rawset(L, -3);
                skip_ws();
                if (pos >= len) return fail("unterminated object");
                if (s[pos] == '}') { ++pos; return true; }
                if (s[pos] != ',') return fail("expected ',' or '}'");
                ++pos;
            }
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
            return parse_number();
        }
        return fail("unexpected character in JSON input");
    }
};

static int l_encode(lua_State* L) {
    if (lua_gettop(L) < 1) lua_pushnil(L);
    bool ok = false;
    char errbuf[256];
    errbuf[0] = '\0';
    {
        std::string out;
        std::string err;
        std::unordered_set<const void*> active;
        ok = encode_value(L, 1, out, active, 0, err);
        if (ok) {
            lua_pushlstring(L, out.data(), out.size());
        } else {
            const size_t n = std::min(err.size(), sizeof(errbuf) - 1);
            std::memcpy(errbuf, err.data(), n);
            errbuf[n] = '\0';
        }
    }
    if (!ok) {
        return luaL_error(L, "%s", errbuf);
    }
    return 1;
}

static int l_decode(lua_State* L) {
    size_t len = 0;
    const char* s = luaL_checklstring(L, 1, &len);
    const int base = lua_gettop(L);
    bool ok = false;
    char errbuf[256];
    errbuf[0] = '\0';
    {
        JsonParser p{s, len, 0, L, {}};
        ok = p.parse_value(0);
        if (ok) {
            p.skip_ws();
            if (p.pos != p.len) {
                ok = false;
                p.err = "trailing garbage after JSON value";
            }
        }
        if (!ok) {
            const size_t n = std::min(p.err.size(), sizeof(errbuf) - 1);
            std::memcpy(errbuf, p.err.data(), n);
            errbuf[n] = '\0';
        }
    }
    if (!ok) {
        lua_settop(L, base);
        return luaL_error(L, "%s", errbuf);
    }
    return 1;
}

}  // namespace

void codec_register(lua_State* L) {
    lua_pushcfunction(L, l_encode); lua_setfield(L, -2, "encode");
    lua_pushcfunction(L, l_decode); lua_setfield(L, -2, "decode");
}

}  // namespace luaguard
