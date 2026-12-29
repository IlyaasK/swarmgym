#include "luaguard.hpp"

#include <cstdint>
#include <string>

namespace luaguard {

// Two-pointer glob matcher with escape and NUL safety, plus table-driven
// RFC 3629 UTF-8 validator/sanitizer replacing invalid bytes with U+FFFD.
namespace {

struct LeadRule {
    uint8_t len;
    uint8_t lo1;
    uint8_t hi1;
};

// Indexed by (lead_byte - 0x80). len == 0 marks invalid lead bytes.
constexpr LeadRule build_rule(uint8_t b) {
    if (b >= 0xC2u && b <= 0xDFu) return {2, 0x80u, 0xBFu};
    if (b == 0xE0u)               return {3, 0xA0u, 0xBFu};
    if (b >= 0xE1u && b <= 0xECu) return {3, 0x80u, 0xBFu};
    if (b == 0xEDu)               return {3, 0x80u, 0x9Fu};
    if (b >= 0xEEu && b <= 0xEFu) return {3, 0x80u, 0xBFu};
    if (b == 0xF0u)               return {4, 0x90u, 0xBFu};
    if (b >= 0xF1u && b <= 0xF3u) return {4, 0x80u, 0xBFu};
    if (b == 0xF4u)               return {4, 0x80u, 0x8Fu};
    return {0, 0, 0};
}

constexpr LeadRule kLeadRules[128] = {
    // 0x80..0x8F (continuations)
    build_rule(0x80), build_rule(0x81), build_rule(0x82), build_rule(0x83),
    build_rule(0x84), build_rule(0x85), build_rule(0x86), build_rule(0x87),
    build_rule(0x88), build_rule(0x89), build_rule(0x8A), build_rule(0x8B),
    build_rule(0x8C), build_rule(0x8D), build_rule(0x8E), build_rule(0x8F),
    // 0x90..0x9F (continuations)
    build_rule(0x90), build_rule(0x91), build_rule(0x92), build_rule(0x93),
    build_rule(0x94), build_rule(0x95), build_rule(0x96), build_rule(0x97),
    build_rule(0x98), build_rule(0x99), build_rule(0x9A), build_rule(0x9B),
    build_rule(0x9C), build_rule(0x9D), build_rule(0x9E), build_rule(0x9F),
    // 0xA0..0xAF (continuations)
    build_rule(0xA0), build_rule(0xA1), build_rule(0xA2), build_rule(0xA3),
    build_rule(0xA4), build_rule(0xA5), build_rule(0xA6), build_rule(0xA7),
    build_rule(0xA8), build_rule(0xA9), build_rule(0xAA), build_rule(0xAB),
    build_rule(0xAC), build_rule(0xAD), build_rule(0xAE), build_rule(0xAF),
    // 0xB0..0xBF (continuations)
    build_rule(0xB0), build_rule(0xB1), build_rule(0xB2), build_rule(0xB3),
    build_rule(0xB4), build_rule(0xB5), build_rule(0xB6), build_rule(0xB7),
    build_rule(0xB8), build_rule(0xB9), build_rule(0xBA), build_rule(0xBB),
    build_rule(0xBC), build_rule(0xBD), build_rule(0xBE), build_rule(0xBF),
    // 0xC0..0xCF (0xC0/0xC1 overlong, 0xC2..0xCF 2-byte)
    build_rule(0xC0), build_rule(0xC1), build_rule(0xC2), build_rule(0xC3),
    build_rule(0xC4), build_rule(0xC5), build_rule(0xC6), build_rule(0xC7),
    build_rule(0xC8), build_rule(0xC9), build_rule(0xCA), build_rule(0xCB),
    build_rule(0xCC), build_rule(0xCD), build_rule(0xCE), build_rule(0xCF),
    // 0xD0..0xDF (2-byte)
    build_rule(0xD0), build_rule(0xD1), build_rule(0xD2), build_rule(0xD3),
    build_rule(0xD4), build_rule(0xD5), build_rule(0xD6), build_rule(0xD7),
    build_rule(0xD8), build_rule(0xD9), build_rule(0xDA), build_rule(0xDB),
    build_rule(0xDC), build_rule(0xDD), build_rule(0xDE), build_rule(0xDF),
    // 0xE0..0xEF (3-byte, special bounds at 0xE0 and 0xED)
    build_rule(0xE0), build_rule(0xE1), build_rule(0xE2), build_rule(0xE3),
    build_rule(0xE4), build_rule(0xE5), build_rule(0xE6), build_rule(0xE7),
    build_rule(0xE8), build_rule(0xE9), build_rule(0xEA), build_rule(0xEB),
    build_rule(0xEC), build_rule(0xED), build_rule(0xEE), build_rule(0xEF),
    // 0xF0..0xFF (4-byte at 0xF0..0xF4, invalid at 0xF5..0xFF)
    build_rule(0xF0), build_rule(0xF1), build_rule(0xF2), build_rule(0xF3),
    build_rule(0xF4), build_rule(0xF5), build_rule(0xF6), build_rule(0xF7),
    build_rule(0xF8), build_rule(0xF9), build_rule(0xFA), build_rule(0xFB),
    build_rule(0xFC), build_rule(0xFD), build_rule(0xFE), build_rule(0xFF),
};

// Bitmask over 0..255 selecting valid continuation bytes (0x80..0xBF).
constexpr uint64_t kContBits[4] = {
    0x0000000000000000ULL,
    0x0000000000000000ULL,
    0xFFFFFFFFFFFFFFFFULL,
    0x0000000000000000ULL,
};

inline bool is_cont_byte(uint8_t b) {
    return ((kContBits[b >> 6] >> (b & 63u)) & 1u) != 0u;
}

}  // namespace

bool cpp_glob_match(const std::string& pattern, const std::string& text) {
    size_t pi = 0;
    size_t ti = 0;
    size_t star_p = std::string::npos;
    size_t star_t = 0;

    const size_t pn = pattern.size();
    const size_t tn = text.size();

    while (ti < tn) {
        if (pi < pn && pattern[pi] == '*') {
            star_p = pi++;
            star_t = ti;
        } else if (pi < pn && pattern[pi] == '?') {
            pi++;
            ti++;
        } else if (pi < pn && pattern[pi] == '\\') {
            const char lit = (pi + 1 < pn) ? pattern[pi + 1] : '\\';
            const size_t step = (pi + 1 < pn) ? 2 : 1;
            if (text[ti] == lit) {
                pi += step;
                ti++;
            } else if (star_p != std::string::npos) {
                pi = star_p + 1;
                ti = ++star_t;
            } else {
                return false;
            }
        } else if (pi < pn && pattern[pi] == text[ti]) {
            pi++;
            ti++;
        } else if (star_p != std::string::npos) {
            pi = star_p + 1;
            ti = ++star_t;
        } else {
            return false;
        }
    }

    while (pi < pn && pattern[pi] == '*') {
        pi++;
    }
    return pi == pn;
}

std::string cpp_utf8_clean(const std::string& input, bool& out_valid) {
    std::string out;
    out.reserve(input.size());
    out_valid = true;

    const size_t n = input.size();
    size_t i = 0;
    while (i < n) {
        const uint8_t b0 = static_cast<uint8_t>(input[i]);
        if (b0 < 0x80u) {
            out.push_back(static_cast<char>(b0));
            ++i;
            continue;
        }

        const LeadRule rule = kLeadRules[b0 & 0x7Fu];
        if (rule.len != 0 && i + rule.len <= n) {
            const uint8_t b1 = static_cast<uint8_t>(input[i + 1]);
            bool ok = (b1 >= rule.lo1 && b1 <= rule.hi1);
            if (ok && rule.len >= 3) {
                ok = is_cont_byte(static_cast<uint8_t>(input[i + 2]));
            }
            if (ok && rule.len == 4) {
                ok = is_cont_byte(static_cast<uint8_t>(input[i + 3]));
            }
            if (ok) {
                out.append(input, i, rule.len);
                i += rule.len;
                continue;
            }
        }

        out_valid = false;
        out.append("\xEF\xBF\xBD", 3);
        ++i;
    }
    return out;
}

static int l_glob_match(lua_State* L) {
    size_t plen = 0, tlen = 0;
    const char* p = luaL_checklstring(L, 1, &plen);
    const char* t = luaL_checklstring(L, 2, &tlen);
    lua_pushboolean(L, cpp_glob_match(std::string(p, plen), std::string(t, tlen)) ? 1 : 0);
    return 1;
}

static int l_utf8_clean(lua_State* L) {
    size_t len = 0;
    const char* s = luaL_checklstring(L, 1, &len);
    bool valid = true;
    std::string out = cpp_utf8_clean(std::string(s, len), valid);
    lua_pushlstring(L, out.data(), out.size());
    lua_pushboolean(L, valid ? 1 : 0);
    return 2;
}

void utf8_register(lua_State* L) {
    lua_pushcfunction(L, l_glob_match); lua_setfield(L, -2, "glob_match");
    lua_pushcfunction(L, l_utf8_clean); lua_setfield(L, -2, "utf8_clean");
}

}  // namespace luaguard
