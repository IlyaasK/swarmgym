#pragma once
#define ZSTD_STATIC_LINKING_ONLY
#include "zstd.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace wit_eval {

struct WitnessSpec {
    bool compress_mode = true;
    std::string dict_mode = "none";
    std::vector<uint8_t> dict;
    std::vector<uint8_t> input;
    std::vector<size_t> chunks;
    int flush_chunks = 0;
    std::vector<std::pair<ZSTD_cParameter, int>> cparams;
    std::vector<std::pair<ZSTD_dParameter, int>> dparams;
};

inline bool hex_decode_even(const std::string& h, std::vector<uint8_t>& out, size_t max_bytes) {
    out.clear();
    if ((h.size() & 1u) != 0 || h.size() / 2 > max_bytes) return false;
    out.reserve(h.size() / 2);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    for (size_t i = 0; i < h.size(); i += 2) {
        int hi = nib(h[i]), lo = nib(h[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

inline std::string hex_encode_bytes(const std::vector<uint8_t>& b) {
    static const char kH[] = "0123456789abcdef";
    std::string s;
    s.reserve(b.size() * 2);
    for (uint8_t v : b) {
        s.push_back(kH[(v >> 4) & 0xFu]);
        s.push_back(kH[v & 0xFu]);
    }
    return s;
}

inline void skip_ws(const std::string& s, size_t& i) {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) ++i;
}

inline bool find_key_val_pos(const std::string& js, const std::string& key, size_t& pos_out) {
    std::string pat = "\"" + key + "\"";
    size_t p = 0;
    while ((p = js.find(pat, p)) != std::string::npos) {
        size_t q = p + pat.size();
        skip_ws(js, q);
        if (q < js.size() && js[q] == ':') {
            ++q;
            skip_ws(js, q);
            pos_out = q;
            return true;
        }
        p += pat.size();
    }
    return false;
}

inline bool parse_opt_str(const std::string& js, const std::string& key, std::string& out, bool& found) {
    size_t p = 0;
    found = false;
    if (!find_key_val_pos(js, key, p)) return true;
    if (p >= js.size() || js[p] != '"') return false;
    ++p;
    std::string r;
    while (p < js.size() && js[p] != '"') {
        if (js[p] == '\\') {
            ++p;
            if (p >= js.size()) return false;
        }
        r.push_back(js[p++]);
    }
    if (p >= js.size() || js[p] != '"') return false;
    out = std::move(r);
    found = true;
    return true;
}

inline bool parse_opt_int(const std::string& js, const std::string& key, int& out, bool& found) {
    size_t p = 0;
    found = false;
    if (!find_key_val_pos(js, key, p)) return true;
    char* endp = nullptr;
    long v = std::strtol(js.c_str() + p, &endp, 10);
    if (endp == js.c_str() + p) return false;
    out = static_cast<int>(v);
    found = true;
    return true;
}

inline bool parse_subobj(const std::string& js, const std::string& key, std::string& sub, bool& found) {
    size_t p = 0;
    found = false;
    if (!find_key_val_pos(js, key, p)) return true;
    if (p >= js.size() || js[p] != '{') return false;
    int depth = 0;
    size_t start = p;
    while (p < js.size()) {
        if (js[p] == '"') {
            ++p;
            while (p < js.size() && js[p] != '"') { if (js[p] == '\\') ++p; ++p; }
        } else if (js[p] == '{') {
            ++depth;
        } else if (js[p] == '}') {
            if (--depth == 0) {
                sub = js.substr(start, p - start + 1);
                found = true;
                return true;
            }
        }
        ++p;
    }
    return false;
}

inline bool parse_chunks_arr(const std::string& js, std::vector<size_t>& chunks) {
    size_t p = 0;
    chunks.clear();
    if (!find_key_val_pos(js, "chunks", p)) {
        chunks.push_back(32768);
        return true;
    }
    if (p >= js.size() || js[p] != '[') return false;
    ++p;
    for (;;) {
        skip_ws(js, p);
        if (p < js.size() && js[p] == ']') { ++p; break; }
        char* endp = nullptr;
        unsigned long v = std::strtoul(js.c_str() + p, &endp, 10);
        if (endp == js.c_str() + p || v == 0 || v > 32768UL) return false;
        chunks.push_back(static_cast<size_t>(v));
        if (chunks.size() > 64) return false;
        p = static_cast<size_t>(endp - js.c_str());
        skip_ws(js, p);
        if (p < js.size() && js[p] == ',') { ++p; continue; }
        if (p < js.size() && js[p] == ']') { ++p; break; }
        return false;
    }
    return !chunks.empty();
}

inline bool parse_witness_file(const std::string& path, WitnessSpec& w, std::string& err) {
    std::ifstream in(path, std::ios::binary);
    if (!in) { err = "unable to read witness file"; return false; }
    std::ostringstream ss;
    ss << in.rdbuf();
    std::string js = ss.str();

    std::string mode_s = "compress", dmode_s = "none", dhex, ihex;
    bool f_mode = false, f_dmode = false, f_dhex = false, f_ihex = false, f_fc = false;
    if (!parse_opt_str(js, "mode", mode_s, f_mode) || !f_mode ||
        (mode_s != "compress" && mode_s != "decompress")) {
        err = "mode must be \"compress\" or \"decompress\"";
        return false;
    }
    w.compress_mode = (mode_s == "compress");
    if (!parse_opt_str(js, "dict_mode", dmode_s, f_dmode) ||
        (dmode_s != "none" && dmode_s != "raw_dict" && dmode_s != "ref_prefix")) {
        err = "dict_mode must be \"none\", \"raw_dict\", or \"ref_prefix\"";
        return false;
    }
    w.dict_mode = dmode_s;
    if (!parse_opt_str(js, "dict_hex", dhex, f_dhex) || !hex_decode_even(dhex, w.dict, 16384)) {
        err = "invalid dict_hex (0..16384 bytes even hex)";
        return false;
    }
    if (w.dict_mode == "none" && !w.dict.empty()) { err = "dict_hex must be empty when dict_mode==\"none\""; return false; }
    if (w.dict_mode == "raw_dict" && w.dict.size() < 8) { err = "raw_dict requires >= 8 bytes"; return false; }
    if (w.dict_mode == "ref_prefix" && w.dict.empty()) { err = "ref_prefix requires >= 1 byte"; return false; }

    if (!parse_opt_str(js, "input_hex", ihex, f_ihex) || !f_ihex || !hex_decode_even(ihex, w.input, 32768)) {
        err = "missing or invalid input_hex (0..32768 bytes even hex)";
        return false;
    }
    if (!w.compress_mode && w.input.empty()) { err = "decompress mode requires non-empty input_hex"; return false; }
    if (!parse_chunks_arr(js, w.chunks)) { err = "invalid chunks array (1..64 ints in 1..32768)"; return false; }
    if (!parse_opt_int(js, "flush_chunks", w.flush_chunks, f_fc) || (w.flush_chunks != 0 && w.flush_chunks != 1)) {
        err = "flush_chunks must be 0 or 1";
        return false;
    }

    std::string csub;
    bool has_csub = false;
    if (!parse_subobj(js, "cparams", csub, has_csub)) { err = "malformed cparams object"; return false; }
    bool saw_csum = false;
    if (has_csub) {
        struct CMap { const char* name; ZSTD_cParameter p; int lo; int hi; };
        static const CMap kCM[] = {
            {"compressionLevel", ZSTD_c_compressionLevel, 1, 22},
            {"windowLog", ZSTD_c_windowLog, 10, 20},
            {"hashLog", ZSTD_c_hashLog, 6, 20},
            {"chainLog", ZSTD_c_chainLog, 6, 21},
            {"searchLog", ZSTD_c_searchLog, 1, 18},
            {"minMatch", ZSTD_c_minMatch, 3, 7},
            {"targetLength", ZSTD_c_targetLength, 0, 4096},
            {"strategy", ZSTD_c_strategy, 1, 9},
            {"enableLongDistanceMatching", ZSTD_c_enableLongDistanceMatching, 0, 2},
            {"ldmHashLog", ZSTD_c_ldmHashLog, 6, 20},
            {"ldmMinMatch", ZSTD_c_ldmMinMatch, 4, 4096},
            {"ldmBucketSizeLog", ZSTD_c_ldmBucketSizeLog, 1, 8},
            {"ldmHashRateLog", ZSTD_c_ldmHashRateLog, 0, 15},
            {"contentSizeFlag", ZSTD_c_contentSizeFlag, 0, 1},
            {"checksumFlag", ZSTD_c_checksumFlag, 0, 1},
            {"dictIDFlag", ZSTD_c_dictIDFlag, 0, 1},
            {"targetCBlockSize", ZSTD_c_targetCBlockSize, 0, 131072},
            {"forceAttachDict", ZSTD_c_forceAttachDict, 0, 2},
        };
        for (const auto& m : kCM) {
            int val = 0; bool f = false;
            if (!parse_opt_int(csub, m.name, val, f)) { err = std::string("bad cparam ") + m.name; return false; }
            if (f) {
                if (val < m.lo || val > m.hi) { err = std::string("cparam out of bounds: ") + m.name; return false; }
                if (m.p == ZSTD_c_targetCBlockSize && val != 0 && val < 1340) { err = "targetCBlockSize must be 0 or >=1340"; return false; }
                if (m.p == ZSTD_c_checksumFlag) saw_csum = true;
                w.cparams.push_back({m.p, val});
            }
        }
    }
    if (!saw_csum) w.cparams.push_back({ZSTD_c_checksumFlag, 1});

    std::string dsub;
    bool has_dsub = false;
    if (!parse_subobj(js, "dparams", dsub, has_dsub)) { err = "malformed dparams object"; return false; }
    if (has_dsub) {
        int v = 0; bool f = false;
        if (!parse_opt_int(dsub, "windowLogMax", v, f)) { err = "bad windowLogMax"; return false; }
        if (f) {
            if (v < 10 || v > 22) { err = "windowLogMax out of range 10..22"; return false; }
            w.dparams.push_back({ZSTD_d_windowLogMax, v});
        }
        f = false;
        if (!parse_opt_int(dsub, "maxBlockSize", v, f)) { err = "bad maxBlockSize"; return false; }
        if (f) {
            if (v < 1024 || v > 131072) { err = "maxBlockSize out of range 1024..131072"; return false; }
            w.dparams.push_back({ZSTD_d_maxBlockSize, v});
        }
    }
    return true;
}

inline bool apply_dctx_dict(ZSTD_DCtx* d, const WitnessSpec& w) {
    if (w.dict_mode == "raw_dict") {
        return !ZSTD_isError(ZSTD_DCtx_loadDictionary_advanced(
            d, w.dict.data(), w.dict.size(), ZSTD_dlm_byCopy, ZSTD_dct_rawContent));
    }
    if (w.dict_mode == "ref_prefix") {
        return !ZSTD_isError(ZSTD_DCtx_refPrefix(d, w.dict.data(), w.dict.size()));
    }
    return true;
}

inline bool run_compress_stream(const WitnessSpec& w, std::vector<uint8_t>& comp_out, std::string& err) {
    comp_out.clear();
    ZSTD_CCtx* c = ZSTD_createCCtx();
    if (!c) { err = "ZSTD_createCCtx failed"; return false; }
    for (const auto& kv : w.cparams) {
        if (ZSTD_isError(ZSTD_CCtx_setParameter(c, kv.first, kv.second))) {
            ZSTD_freeCCtx(c);
            err = "ZSTD_CCtx_setParameter rejected";
            return false;
        }
    }
    if (w.dict_mode == "raw_dict") {
        if (ZSTD_isError(ZSTD_CCtx_loadDictionary_advanced(
                c, w.dict.data(), w.dict.size(), ZSTD_dlm_byCopy, ZSTD_dct_rawContent))) {
            ZSTD_freeCCtx(c); err = "loadDictionary failed"; return false;
        }
    } else if (w.dict_mode == "ref_prefix") {
        if (ZSTD_isError(ZSTD_CCtx_refPrefix(c, w.dict.data(), w.dict.size()))) {
            ZSTD_freeCCtx(c); err = "CCtx_refPrefix failed"; return false;
        }
    }

    static const uint8_t kZero = 0;
    const uint8_t* base = w.input.empty() ? &kZero : w.input.data();
    size_t total = w.input.size(), off = 0, ci = 0;
    uint8_t obuf[8192];
    do {
        size_t step = w.chunks[std::min(ci, w.chunks.size() - 1)];
        ++ci;
        size_t take = std::min(step, total - off);
        bool is_last = (off + take == total);
        ZSTD_EndDirective dir = is_last ? ZSTD_e_end : (w.flush_chunks ? ZSTD_e_flush : ZSTD_e_continue);
        ZSTD_inBuffer in{base + off, take, 0};
        size_t rem = 0;
        do {
            ZSTD_outBuffer ob{obuf, sizeof(obuf), 0};
            rem = ZSTD_compressStream2(c, &ob, &in, dir);
            if (ZSTD_isError(rem)) {
                err = ZSTD_getErrorName(rem);
                ZSTD_freeCCtx(c);
                return false;
            }
            if (ob.pos > 0) {
                if (comp_out.size() + ob.pos > 262144) { ZSTD_freeCCtx(c); err = "compressed output >256KiB"; return false; }
                comp_out.insert(comp_out.end(), obuf, obuf + ob.pos);
            }
        } while (in.pos < in.size || ((dir == ZSTD_e_flush || dir == ZSTD_e_end) && rem != 0));
        off += take;
    } while (off < total);

    ZSTD_freeCCtx(c);
    return true;
}

inline bool run_decompress_stream(const WitnessSpec& w, const uint8_t* src, size_t src_len,
                                  bool apply_dparams, std::vector<uint8_t>& dec_out, std::string& err) {
    dec_out.clear();
    if (src_len == 0) { err = "empty compressed stream"; return false; }
    ZSTD_DCtx* d = ZSTD_createDCtx();
    if (!d) { err = "ZSTD_createDCtx failed"; return false; }
    if (!w.dparams.empty() || apply_dparams) {
        for (const auto& kv : w.dparams) {
            if (ZSTD_isError(ZSTD_DCtx_setParameter(d, kv.first, kv.second))) {
                ZSTD_freeDCtx(d); err = "ZSTD_DCtx_setParameter rejected"; return false;
            }
        }
    }
    if (!apply_dctx_dict(d, w)) {
        ZSTD_freeDCtx(d); err = "DCtx dictionary/prefix attach failed"; return false;
    }
    uint8_t obuf[8192];
    size_t off = 0, ci = 0, last_ret = 1;
    while (off < src_len) {
        size_t step = apply_dparams ? w.chunks[std::min(ci, w.chunks.size() - 1)] : 8192u;
        ++ci;
        size_t take = std::min(step, src_len - off);
        ZSTD_inBuffer in{src + off, take, 0};
        while (in.pos < in.size) {
            for (;;) {
                ZSTD_outBuffer ob{obuf, sizeof(obuf), 0};
                last_ret = ZSTD_decompressStream(d, &ob, &in);
                if (ZSTD_isError(last_ret)) {
                    err = ZSTD_getErrorName(last_ret);
                    ZSTD_freeDCtx(d);
                    return false;
                }
                if (ob.pos > 0) {
                    if (dec_out.size() + ob.pos > 131072) { ZSTD_freeDCtx(d); err = "decoded output >128KiB"; return false; }
                    dec_out.insert(dec_out.end(), obuf, obuf + ob.pos);
                }
                if (last_ret == 0 || ob.pos < ob.size) break;
            }
        }
        off += take;
    }
    while (last_ret != 0) {
        ZSTD_inBuffer empty_in{src + src_len, 0, 0};
        ZSTD_outBuffer ob{obuf, sizeof(obuf), 0};
        size_t prev = last_ret;
        last_ret = ZSTD_decompressStream(d, &ob, &empty_in);
        if (ZSTD_isError(last_ret)) {
            err = ZSTD_getErrorName(last_ret);
            ZSTD_freeDCtx(d);
            return false;
        }
        if (ob.pos > 0) {
            if (dec_out.size() + ob.pos > 131072) { ZSTD_freeDCtx(d); err = "decoded output >128KiB"; return false; }
            dec_out.insert(dec_out.end(), obuf, obuf + ob.pos);
        }
        if (ob.pos == 0 && last_ret == prev) break;
    }
    ZSTD_freeDCtx(d);
    if (last_ret != 0) { err = "incomplete zstd frame at EOF"; return false; }
    return true;
}

} // namespace wit_eval
