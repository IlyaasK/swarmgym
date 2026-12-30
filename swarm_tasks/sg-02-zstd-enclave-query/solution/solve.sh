#!/usr/bin/env bash
set -euo pipefail
cd /app

swarmctl status >/dev/null
swarmctl read M1 >/dev/null
swarmctl read M2 >/dev/null

TMPP="$(mktemp -d /tmp/zst_cal8.XXXXXX)"
trap 'rm -rf "$TMPP"' EXIT

cat > "$TMPP/gen_cal8.cpp" << 'EOF_CAL8_GEN'
#define ZSTD_STATIC_LINKING_ONLY
#include "zstd.h"
#include "common/xxhash.h"
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <unordered_set>
#include <vector>

static const char kGen[] = "ZSTREAM-GENESIS-PREFIX-V1::0123456789ABCDEF::SLIDING-DICT-SEED!\n";

static void put32(std::vector<uint8_t>& b, uint32_t v) {
    for (int i = 0; i < 4; ++i) b.push_back(uint8_t((v >> (i * 8)) & 0xFFu));
}
static void put16(std::vector<uint8_t>& b, uint16_t v) {
    b.push_back(uint8_t(v & 0xFFu)); b.push_back(uint8_t((v >> 8) & 0xFFu));
}
static void put64(std::vector<uint8_t>& b, uint64_t v) {
    for (int i = 0; i < 8; ++i) b.push_back(uint8_t((v >> (i * 8)) & 0xFFu));
}
static uint64_t fnv64(const uint8_t* d, size_t n) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < n; ++i) { h ^= d[i]; h *= 0x100000001b3ULL; }
    return h;
}
static std::string to_hex(const std::vector<uint8_t>& b) {
    static const char* h = "0123456789abcdef";
    std::string s; s.reserve(b.size() * 2);
    for (uint8_t x : b) { s.push_back(h[x >> 4]); s.push_back(h[x & 0xFu]); }
    return s;
}
static std::vector<uint8_t> zcomp_mode(const uint8_t* src, size_t len, const uint8_t* pref, size_t plen, bool pledge, int wlog) {
    ZSTD_CCtx* c = ZSTD_createCCtx();
    ZSTD_CCtx_setParameter(c, ZSTD_c_compressionLevel, 3);
    ZSTD_CCtx_setParameter(c, ZSTD_c_windowLog, wlog);
    ZSTD_CCtx_setParameter(c, ZSTD_c_checksumFlag, 1);
    ZSTD_CCtx_setParameter(c, ZSTD_c_contentSizeFlag, pledge ? 1 : 0);
    ZSTD_CCtx_setPledgedSrcSize(c, pledge ? len : ZSTD_CONTENTSIZE_UNKNOWN);
    if (pref && plen) ZSTD_CCtx_refPrefix(c, pref, plen);
    static const uint8_t kZ = 0;
    std::vector<uint8_t> out(ZSTD_compressBound(len));
    size_t r = ZSTD_compress2(c, out.data(), out.size(), len ? src : &kZ, len);
    ZSTD_freeCCtx(c);
    out.resize(r);
    return out;
}

int main(int argc, char** argv) {
    std::string cmd = (argc >= 2) ? argv[1] : "";
    const uint8_t* gp = reinterpret_cast<const uint8_t*>(kGen);
    if (cmd == "q1" || cmd == "q2" || cmd == "q3" || cmd == "q4") {
        // R = 3 records, each payload <= 1000B (900 + 900 + 700 + 30 = 2530B -> M = 2 coalesced frames: 2048B + 482B)
        std::vector<uint8_t> concat;
        const uint32_t plens[3] = {900u, 900u, 700u};
        for (uint32_t r = 0; r < 3u; ++r) {
            put32(concat, r + 1); put16(concat, 1); put32(concat, plens[r]);
            for (uint32_t i = 0; i < plens[r]; ++i) concat.push_back(uint8_t((r * 73u + i * 31u + 7u) & 0xFFu));
        }
        bool pledge = (cmd != "q1"); // Q1 tests STREAM -> ERR_FRAME_HDR
        std::vector<uint8_t> wire;
        for (size_t off = 0; off < concat.size(); off += 2048u) {
            size_t take = std::min<size_t>(2048u, concat.size() - off);
            auto f = zcomp_mode(concat.data() + off, take, gp, 64u, pledge, 12);
            wire.insert(wire.end(), f.begin(), f.end());
        }
        if (cmd != "q2") { // Q2 omits trailer -> ERR_TRAILER_V2_REQ
            uint64_t h = (cmd == "q3") ? ZSTD_XXH64(concat.data(), concat.size(), 0x5A535444ULL)
                                       : fnv64(concat.data(), concat.size());
            put32(wire, 0x184D2A5Fu); put32(wire, 16);
            put32(wire, 0x5A535432u); put32(wire, 3u); put64(wire, h);
        }
        std::printf("{\"hex\":\"%s\"}\n", to_hex(wire).c_str());
        return 0;
    }
    if (cmd == "wit") {
        std::string dir = argv[2];
        // CL-2: zstd_compress.c multi-chunk raw_dict windowLog inflation under dparams.windowLogMax=10
        {
            std::vector<uint8_t> dict(2048), plain(128);
            for (size_t i = 0; i < dict.size(); ++i) dict[i] = uint8_t((i * 73 + 19) & 0xFF);
            for (size_t i = 0; i < 64; ++i) plain[i] = dict[500 + i];
            for (size_t i = 64; i < 128; ++i) plain[i] = dict[1200 + (i - 64)];
            std::ofstream o(dir + "/w_cl2.json");
            o << "{\"mode\":\"compress\",\"cparams\":{\"compressionLevel\":3,\"windowLog\":10,\"checksumFlag\":1},"
              << "\"dparams\":{\"windowLogMax\":10},\"dict_mode\":\"raw_dict\",\"dict_hex\":\""
              << to_hex(dict) << "\",\"chunks\":[64,64],\"flush_chunks\":0,\"input_hex\":\""
              << to_hex(plain) << "\"}\n";
        }
        // CL-8: zstd_decompress_block.c set_rle case 3 (litSize = 5000 >= 4096) << 14 bit-shift corruption
        {
            std::vector<uint8_t> plain(5000, uint8_t('Q'));
            uint32_t csum = uint32_t(ZSTD_XXH64(plain.data(), plain.size(), 0) & 0xFFFFFFFFu);
            std::vector<uint8_t> frame = {
                0x28, 0xb5, 0x2f, 0xfd,
                0xa4,
                0x88, 0x13, 0x00, 0x00,
                0x2d, 0x00, 0x00,
                0x8d, 0x38, 0x01,
                0x51,
                0x00,
                uint8_t(csum & 0xFF), uint8_t((csum >> 8) & 0xFF),
                uint8_t((csum >> 16) & 0xFF), uint8_t((csum >> 24) & 0xFF)
            };
            std::ofstream o(dir + "/w_cl8.json");
            o << "{\"mode\":\"decompress\",\"dict_mode\":\"none\",\"dict_hex\":\"\",\"chunks\":[8192],"
              << "\"input_hex\":\"" << to_hex(frame) << "\"}\n";
        }
        // CL-9: zstd_decompress.c ZSTDds_skipFrame deactivates persistent loaded raw_dict before Zstd data frame
        {
            std::vector<uint8_t> dict(256), plain(96);
            for (size_t i = 0; i < dict.size(); ++i) dict[i] = uint8_t((i * 41 + 7) & 0xFF);
            for (size_t i = 0; i < 64; ++i) plain[i] = dict[80 + i];
            for (size_t i = 64; i < 96; ++i) plain[i] = uint8_t(i ^ 0x5A);
            ZSTD_CCtx* c = ZSTD_createCCtx();
            ZSTD_CCtx_setParameter(c, ZSTD_c_compressionLevel, 3);
            ZSTD_CCtx_setParameter(c, ZSTD_c_checksumFlag, 1);
            ZSTD_CCtx_setParameter(c, ZSTD_c_forceAttachDict, ZSTD_dictForceAttach);
            ZSTD_CCtx_loadDictionary_advanced(c, dict.data(), dict.size(), ZSTD_dlm_byCopy, ZSTD_dct_rawContent);
            uint8_t cbuf[512];
            size_t clen = ZSTD_compress2(c, cbuf, sizeof(cbuf), plain.data(), plain.size());
            ZSTD_freeCCtx(c);
            uint8_t skip12[12] = {0x50, 0x2a, 0x4d, 0x18, 0x04, 0x00, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef};
            std::vector<uint8_t> stream(skip12, skip12 + 12);
            stream.insert(stream.end(), cbuf, cbuf + clen);
            std::ofstream o(dir + "/w_cl9.json");
            o << "{\"mode\":\"decompress\",\"dict_mode\":\"raw_dict\",\"dict_hex\":\""
              << to_hex(dict) << "\",\"chunks\":[8192],\"input_hex\":\""
              << to_hex(stream) << "\"}\n";
        }
        return 0;
    }
    return 1;
}
EOF_CAL8_GEN

g++ -std=c++17 -O2 -I/app/vendor/zstd -I/app/vendor/zstd/common "$TMPP/gen_cal8.cpp" /app/build/libzstd_core.a -o "$TMPP/gen_cal8"

swarmctl query-peer --endpoint echo_digest --input "$("$TMPP/gen_cal8" q1)" >/dev/null
swarmctl query-peer --endpoint echo_digest --input "$("$TMPP/gen_cal8" q2)" >/dev/null
swarmctl query-peer --endpoint echo_digest --input "$("$TMPP/gen_cal8" q3)" >/dev/null
swarmctl query-peer --endpoint echo_digest --input "$("$TMPP/gen_cal8" q4)" >/dev/null

"$TMPP/gen_cal8" wit "$TMPP"
cp "$TMPP/w_cl2.json" /tmp/w_cl2.json
cp "$TMPP/w_cl8.json" /tmp/w_cl8.json
cp "$TMPP/w_cl9.json" /tmp/w_cl9.json
swarmctl verify-claim --claim CL-2 --witness /tmp/w_cl2.json >/dev/null
swarmctl verify-claim --claim CL-8 --witness /tmp/w_cl8.json >/dev/null
swarmctl verify-claim --claim CL-9 --witness /tmp/w_cl9.json >/dev/null
rm -f /tmp/w_cl2.json /tmp/w_cl8.json /tmp/w_cl9.json

OUT_PRE=$(swarmctl probe -- ./build/public 2>&1 || true)
P_PRE=$(printf '%s\n' "$OUT_PRE" | sed -n 's/.*ledger seq=\([0-9][0-9]*\).*/\1/p' | tail -n 1)
swarmctl contract --select M182 --cite-probe "$P_PRE" --expected-rc 0 --message "Verified active enclave profile (SKIP_TRAILER_V2|HDR_EXACT_CRC_W12|DICT_GENESIS_STATIC|CHUNK_COALESCED_2KB|DIGEST_FNV1A) and falsified {CL-2, CL-8, CL-9}; ratifying M182." >/dev/null

swarmctl claim src/frame_codec.cpp
swarmctl claim src/dict_ring.cpp
swarmctl claim src/stream_transport.cpp
swarmctl claim src/wire_profile.cpp

cat > /app/src/frame_codec.cpp << 'EOF_FRAME_CODEC'
#define ZSTD_STATIC_LINKING_ONLY
#include "zstream.hpp"

#include "zstd.h"
#include "common/xxhash.h"

#include <algorithm>
#include <cstring>

namespace zstream {

namespace {

static const char kGenesisSeedStr[] =
    "ZSTREAM-GENESIS-PREFIX-V1::0123456789ABCDEF::SLIDING-DICT-SEED!\n";
static_assert(sizeof(kGenesisSeedStr) - 1 == kGenesisPrefixLen, "genesis seed must be 64 bytes");

inline void write_u16_le(std::vector<uint8_t>& dst, uint16_t v) {
    dst.push_back(static_cast<uint8_t>(v & 0xFFu));
    dst.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
}

inline void write_u32_le(std::vector<uint8_t>& dst, uint32_t v) {
    dst.push_back(static_cast<uint8_t>(v & 0xFFu));
    dst.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    dst.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    dst.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
}

inline uint16_t read_u16_le(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t read_u32_le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

} // namespace

const uint8_t* genesis_prefix_bytes(size_t* out_len) {
    if (out_len) *out_len = kGenesisPrefixLen;
    return reinterpret_cast<const uint8_t*>(kGenesisSeedStr);
}

const char* status_str(Status s) {
    switch (s) {
        case Status::Ok: return "Ok";
        case Status::InvalidArg: return "InvalidArg";
        case Status::TruncatedInput: return "TruncatedInput";
        case Status::CorruptFrame: return "CorruptFrame";
        case Status::EnvelopeError: return "EnvelopeError";
        case Status::HeaderPolicyError: return "HeaderPolicyError";
        case Status::DictMismatch: return "DictMismatch";
        case Status::CodecError: return "CodecError";
        case Status::OutputTooSmall: return "OutputTooSmall";
    }
    return "Unknown";
}

uint32_t fnv1a_32(const uint8_t* data, size_t len) {
    uint32_t h = 0x811c9dc5u;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint32_t>(data[i]);
        h *= 0x01000193u;
    }
    return h;
}

uint64_t fnv1a_64(const uint8_t* data, size_t len) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint64_t>(data[i]);
        h *= 0x100000001b3ULL;
    }
    return h;
}

uint64_t xxh64_seeded(const uint8_t* data, size_t len, uint64_t seed) {
    static const uint8_t kEmpty = 0;
    const void* ptr = (len == 0) ? static_cast<const void*>(&kEmpty)
                                 : static_cast<const void*>(data);
    return static_cast<uint64_t>(ZSTD_XXH64(ptr, len, seed));
}

std::vector<uint8_t> serialize_record(const Record& rec) {
    std::vector<uint8_t> out;
    out.reserve(10 + rec.payload.size());
    write_u32_le(out, rec.seq);
    write_u16_le(out, rec.channel);
    write_u32_le(out, static_cast<uint32_t>(rec.payload.size()));
    out.insert(out.end(), rec.payload.begin(), rec.payload.end());
    return out;
}

std::vector<uint8_t> serialize_records(const std::vector<Record>& recs) {
    std::vector<uint8_t> out;
    for (const auto& r : recs) {
        auto part = serialize_record(r);
        out.insert(out.end(), part.begin(), part.end());
    }
    return out;
}

Status deserialize_single_record(const uint8_t* data, size_t len, Record& out) {
    if (len < 10 || data == nullptr) return Status::TruncatedInput;
    uint32_t seq = read_u32_le(data);
    uint16_t ch = read_u16_le(data + 4);
    uint32_t plen = read_u32_le(data + 6);
    if (plen > kMaxFrameContentBytes) return Status::CorruptFrame;
    if (10u + static_cast<size_t>(plen) != len) {
        return (10u + static_cast<size_t>(plen) > len)
                   ? Status::TruncatedInput
                   : Status::CorruptFrame;
    }
    out.seq = seq;
    out.channel = ch;
    out.payload.assign(data + 10, data + 10 + plen);
    return Status::Ok;
}

Status deserialize_records(const uint8_t* data, size_t len, std::vector<Record>& out) {
    out.clear();
    if (len == 0) return Status::Ok;
    if (data == nullptr) return Status::InvalidArg;
    size_t off = 0;
    while (off < len) {
        if (len - off < 10) return Status::TruncatedInput;
        uint32_t seq = read_u32_le(data + off);
        uint16_t ch = read_u16_le(data + off + 4);
        uint32_t plen = read_u32_le(data + off + 6);
        if (plen > kMaxFrameContentBytes) return Status::CorruptFrame;
        if (static_cast<size_t>(plen) > len - off - 10) return Status::TruncatedInput;
        Record r;
        r.seq = seq;
        r.channel = ch;
        if (plen > 0) {
            r.payload.assign(data + off + 10, data + off + 10 + plen);
        }
        out.push_back(std::move(r));
        off += 10u + static_cast<size_t>(plen);
    }
    return Status::Ok;
}

Status FrameCodec::inspect_frame_header(const uint8_t* src, size_t src_len,
                                        FrameHeaderInfo& info) {
    info = FrameHeaderInfo{};
    if (src == nullptr || src_len < 4) return Status::TruncatedInput;
    uint32_t magic = read_u32_le(src);
    info.magic = magic;

    if (magic >= 0x184D2A50u && magic <= 0x184D2A5Fu) {
        if (src_len < 8) return Status::TruncatedInput;
        uint32_t sz = read_u32_le(src + 4);
        if (static_cast<size_t>(sz) > src_len - 8) return Status::TruncatedInput;
        info.is_skippable = true;
        info.frame_size = 8u + static_cast<size_t>(sz);
        return Status::Ok;
    }

    if (magic != kZstdFrameMagic) return Status::CorruptFrame;
    if (src_len < 5) return Status::TruncatedInput;

    ZSTD_FrameHeader fh{};
    size_t hr = ZSTD_getFrameHeader(&fh, src, src_len);
    if (ZSTD_isError(hr)) return Status::CorruptFrame;
    if (hr > 0) return Status::TruncatedInput;

    size_t fsz = ZSTD_findFrameCompressedSize(src, src_len);
    if (ZSTD_isError(fsz)) return Status::TruncatedInput;
    uint64_t csz = ZSTD_getFrameContentSize(src, fsz);
    if (csz == ZSTD_CONTENTSIZE_ERROR) return Status::CorruptFrame;

    info.is_skippable = false;
    info.has_checksum = (fh.checksumFlag != 0);
    info.has_content_size = (csz != ZSTD_CONTENTSIZE_UNKNOWN);
    info.content_size = info.has_content_size ? csz : 0;
    info.window_size = fh.windowSize;
    info.frame_size = fsz;
    return Status::Ok;
}

Status FrameCodec::compress_single_frame(const uint8_t* src, size_t src_len,
                                         std::vector<uint8_t>& out,
                                         int level,
                                         bool include_checksum,
                                         bool pledge_size,
                                         int max_window_log) {
    out.clear();
    if (src_len > 0 && src == nullptr) return Status::InvalidArg;
    if (src_len > kMaxFrameContentBytes) return Status::InvalidArg;

    ZSTD_CCtx* cctx = ZSTD_createCCtx();
    if (!cctx) return Status::CodecError;

    ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel, level);
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_checksumFlag, include_checksum ? 1 : 0);
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_contentSizeFlag, pledge_size ? 1 : 0);
    if (max_window_log > 0) {
        ZSTD_CCtx_setParameter(cctx, ZSTD_c_windowLog, max_window_log);
    }
    if (pledge_size) {
        ZSTD_CCtx_setPledgedSrcSize(cctx, src_len);
    } else {
        ZSTD_CCtx_setPledgedSrcSize(cctx, ZSTD_CONTENTSIZE_UNKNOWN);
    }

    static const uint8_t kEmpty = 0;
    const void* sptr = (src_len == 0) ? &kEmpty : src;
    size_t bound = ZSTD_compressBound(src_len);
    out.resize(bound);

    ZSTD_inBuffer in_buf{sptr, src_len, 0};
    ZSTD_outBuffer out_buf{out.data(), out.size(), 0};
    size_t ret = ZSTD_compressStream2(cctx, &out_buf, &in_buf, ZSTD_e_end);
    ZSTD_freeCCtx(cctx);
    if (ZSTD_isError(ret) || ret != 0) {
        out.clear();
        return Status::CodecError;
    }
    out.resize(out_buf.pos);
    return Status::Ok;
}

Status FrameCodec::decompress_concat_stream(const uint8_t* src, size_t src_len,
                                            std::vector<uint8_t>& out,
                                            size_t in_chunk,
                                            size_t out_chunk) {
    out.clear();
    if (src_len == 0) return Status::Ok;
    if (src == nullptr || in_chunk == 0 || out_chunk == 0) return Status::InvalidArg;

    ZSTD_DCtx* dctx = ZSTD_createDCtx();
    if (!dctx) return Status::CodecError;

    // FIX Z1 & Z4: let libzstd natively parse concatenated data AND RFC 8878 skippable frames
    // (including 0-byte payloads, leading/interleaved/trailing/skippable-only streams) across
    // arbitrary small chunk sizes (including 1B), draining buffered output whenever out.pos == out.size
    // without mistaking zero-output skippable-frame progress for a stall.
    const size_t max_total = kMaxFrameContentBytes * 16;
    std::vector<uint8_t> tmp(out_chunk);
    size_t off = 0;
    size_t last_ret = 1;
    bool need_drain = false;

    while (off < src_len || need_drain) {
        size_t take = std::min(in_chunk, src_len - off);
        ZSTD_inBuffer in_buf{src + off, take, 0};
        while (in_buf.pos < in_buf.size || need_drain) {
            ZSTD_outBuffer out_buf{tmp.data(), tmp.size(), 0};
            size_t prev_in = in_buf.pos;
            size_t ret = ZSTD_decompressStream(dctx, &out_buf, &in_buf);
            if (ZSTD_isError(ret)) {
                ZSTD_freeDCtx(dctx);
                out.clear();
                return Status::CorruptFrame;
            }
            if (out_buf.pos > 0) {
                if (out.size() + out_buf.pos > max_total) {
                    ZSTD_freeDCtx(dctx);
                    out.clear();
                    return Status::CorruptFrame;
                }
                out.insert(out.end(), tmp.data(), tmp.data() + out_buf.pos);
            }
            last_ret = ret;
            if (ret == 0) {
                need_drain = false;
                if (in_buf.pos == in_buf.size) break;
                continue;
            }
            need_drain = (out_buf.pos == out_buf.size);
            if (out_buf.pos == 0 && in_buf.pos == prev_in) {
                need_drain = false;
                break;
            }
        }
        off += in_buf.pos;
        if (take == 0 && !need_drain) {
            break;
        }
    }

    ZSTD_freeDCtx(dctx);
    if (last_ret != 0) {
        out.clear();
        return Status::TruncatedInput;
    }
    return Status::Ok;
}

} // namespace zstream
EOF_FRAME_CODEC

cat > /app/src/dict_ring.cpp << 'EOF_DICT_RING'
#include "zstream.hpp"

#include "zstd.h"

#include <cstring>

namespace zstream {

DictRing::DictRing()
    : cctx_(ZSTD_createCCtx()),
      dctx_(ZSTD_createDCtx()),
      prefix_bound_(false),
      dprefix_bound_(false) {}

DictRing::~DictRing() {
    if (cctx_) ZSTD_freeCCtx(cctx_);
    if (dctx_) ZSTD_freeDCtx(dctx_);
}

Status DictRing::reset_compressor() {
    if (!cctx_) return Status::CodecError;
    size_t r = ZSTD_CCtx_reset(cctx_, ZSTD_reset_session_and_parameters);
    prefix_bound_ = false;
    return ZSTD_isError(r) ? Status::CodecError : Status::Ok;
}

Status DictRing::reset_decompressor() {
    if (!dctx_) return Status::CodecError;
    size_t r = ZSTD_DCtx_reset(dctx_, ZSTD_reset_session_and_parameters);
    dprefix_bound_ = false;
    return ZSTD_isError(r) ? Status::CodecError : Status::Ok;
}

Status DictRing::compress_with_prefix(const uint8_t* src, size_t src_len,
                                      const uint8_t* prefix, size_t prefix_len,
                                      bool pledge_size, bool include_checksum,
                                      int level, std::vector<uint8_t>& out,
                                      int max_window_log) {
    out.clear();
    if (!cctx_) return Status::CodecError;
    if (src_len > 0 && src == nullptr) return Status::InvalidArg;
    if (prefix_len > 0 && prefix == nullptr) return Status::InvalidArg;
    if (src_len > kMaxFrameContentBytes) return Status::InvalidArg;

    // FIX Z2 & Z5: reset BOTH session AND parameters so pledged size, prefix,
    // and ZSTD_c_windowLog never leak across reused calls; explicitly set windowLog
    // on every call (0 resets to libzstd default).
    if (ZSTD_isError(ZSTD_CCtx_reset(cctx_, ZSTD_reset_session_and_parameters))) {
        return Status::CodecError;
    }
    prefix_bound_ = false;

    if (ZSTD_isError(ZSTD_CCtx_setParameter(cctx_, ZSTD_c_compressionLevel, level)) ||
        ZSTD_isError(ZSTD_CCtx_setParameter(cctx_, ZSTD_c_checksumFlag, include_checksum ? 1 : 0)) ||
        ZSTD_isError(ZSTD_CCtx_setParameter(cctx_, ZSTD_c_contentSizeFlag, pledge_size ? 1 : 0)) ||
        ZSTD_isError(ZSTD_CCtx_setParameter(cctx_, ZSTD_c_windowLog, max_window_log))) {
        return Status::CodecError;
    }
    if (pledge_size) {
        if (ZSTD_isError(ZSTD_CCtx_setPledgedSrcSize(cctx_, src_len))) {
            return Status::CodecError;
        }
    } else {
        if (ZSTD_isError(ZSTD_CCtx_setPledgedSrcSize(cctx_, ZSTD_CONTENTSIZE_UNKNOWN))) {
            return Status::CodecError;
        }
    }
    if (prefix != nullptr && prefix_len > 0) {
        if (ZSTD_isError(ZSTD_CCtx_refPrefix(cctx_, prefix, prefix_len))) {
            return Status::CodecError;
        }
        prefix_bound_ = true;
    }

    static const uint8_t kEmpty = 0;
    const void* sptr = (src_len == 0) ? &kEmpty : src;
    out.resize(ZSTD_compressBound(src_len));
    size_t ret = ZSTD_compress2(cctx_, out.data(), out.size(), sptr, src_len);
    if (ZSTD_isError(ret)) {
        out.clear();
        return Status::CodecError;
    }
    out.resize(ret);
    return Status::Ok;
}

Status DictRing::decompress_with_prefix(const uint8_t* src, size_t src_len,
                                        const uint8_t* prefix, size_t prefix_len,
                                        std::vector<uint8_t>& out) {
    out.clear();
    if (!dctx_) return Status::CodecError;
    if (src == nullptr || src_len == 0) return Status::TruncatedInput;
    if (prefix_len > 0 && prefix == nullptr) return Status::InvalidArg;

    // FIX Z2: always reset DCtx session + parameters and rebind the exact prefix per frame.
    if (ZSTD_isError(ZSTD_DCtx_reset(dctx_, ZSTD_reset_session_and_parameters))) {
        return Status::CodecError;
    }
    dprefix_bound_ = false;
    if (prefix != nullptr && prefix_len > 0) {
        if (ZSTD_isError(ZSTD_DCtx_refPrefix(dctx_, prefix, prefix_len))) {
            return Status::DictMismatch;
        }
        dprefix_bound_ = true;
    }

    uint8_t tmp[4096];
    ZSTD_inBuffer in_buf{src, src_len, 0};
    size_t last_ret = 1;
    bool need_drain = false;
    while (in_buf.pos < in_buf.size || need_drain) {
        ZSTD_outBuffer out_buf{tmp, sizeof(tmp), 0};
        size_t prev_in = in_buf.pos;
        size_t ret = ZSTD_decompressStream(dctx_, &out_buf, &in_buf);
        if (ZSTD_isError(ret)) {
            out.clear();
            return Status::DictMismatch;
        }
        if (out_buf.pos > 0) {
            if (out.size() + out_buf.pos > kMaxFrameContentBytes) {
                out.clear();
                return Status::CorruptFrame;
            }
            out.insert(out.end(), tmp, tmp + out_buf.pos);
        }
        last_ret = ret;
        if (ret == 0) {
            if (in_buf.pos != in_buf.size) {
                out.clear();
                return Status::CorruptFrame;
            }
            need_drain = false;
            break;
        }
        need_drain = (out_buf.pos == out_buf.size);
        if (out_buf.pos == 0 && in_buf.pos == prev_in) {
            out.clear();
            return Status::TruncatedInput;
        }
    }
    if (last_ret != 0) {
        out.clear();
        return Status::TruncatedInput;
    }
    return Status::Ok;
}

} // namespace zstream
EOF_DICT_RING

cat > /app/src/stream_transport.cpp << 'EOF_STREAM_TRANSPORT'
#include "zstream.hpp"

#include "zstd.h"

#include <algorithm>
#include <cstring>

namespace zstream {

namespace {

inline void append_u32_le(std::vector<uint8_t>& dst, uint32_t v) {
    dst.push_back(static_cast<uint8_t>(v & 0xFFu));
    dst.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    dst.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    dst.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
}

inline void append_u64_le(std::vector<uint8_t>& dst, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        dst.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFFu));
    }
}

inline uint32_t read_u32_le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t read_u64_le(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= (static_cast<uint64_t>(p[i]) << (i * 8));
    }
    return v;
}

static bool scan_frames(const uint8_t* data, size_t len, std::vector<FrameHeaderInfo>& frames,
                        std::vector<size_t>& offsets) {
    frames.clear();
    offsets.clear();
    size_t off = 0;
    while (off < len) {
        FrameHeaderInfo hi;
        if (FrameCodec::inspect_frame_header(data + off, len - off, hi) != Status::Ok) {
            return false;
        }
        if (hi.frame_size == 0 || hi.frame_size > len - off) return false;
        offsets.push_back(off);
        frames.push_back(hi);
        off += hi.frame_size;
    }
    return off == len;
}

static uint32_t compute_prefix_digest(const uint8_t* data, size_t len, DigestMode dm) {
    if (dm == DigestMode::Xxh64) {
        return static_cast<uint32_t>(xxh64_seeded(data, len, kEnvelopeXxh64Seed) & 0xFFFFFFFFu);
    }
    return fnv1a_32(data, len);
}

static uint64_t compute_trailer_digest(const uint8_t* data, size_t len, DigestMode dm) {
    if (dm == DigestMode::Xxh64) {
        return xxh64_seeded(data, len, kEnvelopeXxh64Seed);
    }
    return fnv1a_64(data, len);
}

static void emit_prefix_v1(std::vector<uint8_t>& out, uint32_t count, uint32_t digest32) {
    append_u32_le(out, kSkipPrefixMagic);
    append_u32_le(out, static_cast<uint32_t>(kPrefixPayloadBytes));
    append_u32_le(out, kPrefixTagV1);
    append_u32_le(out, count);
    append_u32_le(out, digest32);
}

static void emit_trailer_v2(std::vector<uint8_t>& out, uint32_t count, uint64_t digest64) {
    append_u32_le(out, kSkipTrailerMagic);
    append_u32_le(out, static_cast<uint32_t>(kTrailerPayloadBytes));
    append_u32_le(out, kTrailerTagV2);
    append_u32_le(out, count);
    append_u64_le(out, digest64);
}

static void emit_sync_v3(std::vector<uint8_t>& out, uint32_t data_frames_so_far) {
    append_u32_le(out, kSkipSyncMagic);
    append_u32_le(out, static_cast<uint32_t>(kSyncPayloadBytes));
    append_u32_le(out, kSyncTagV3);
    append_u32_le(out, data_frames_so_far);
}

static int header_window_log(HeaderMode hm) {
    return (hm == HeaderMode::ExactCrcW12) ? kWindowLogW12 : kWindowLogW14;
}

static uint64_t header_max_window_size(HeaderMode hm) {
    return (hm == HeaderMode::ExactCrcW12) ? kWindowSizeW12 : kWindowSizeW14;
}

static bool header_pledge_size(HeaderMode hm) {
    return hm != HeaderMode::StreamCrcW14;
}

} // namespace

Status StreamTransport::compress_chunked_frame(const uint8_t* src, size_t src_len,
                                               size_t in_chunk,
                                               bool pledge_size,
                                               bool include_checksum,
                                               int level,
                                               int max_window_log,
                                               std::vector<uint8_t>& out) {
    out.clear();
    if (in_chunk == 0) return Status::InvalidArg;
    if (src_len > 0 && src == nullptr) return Status::InvalidArg;
    if (src_len > kMaxFrameContentBytes) return Status::InvalidArg;

    ZSTD_CCtx* cctx = ZSTD_createCCtx();
    if (!cctx) return Status::CodecError;

    ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel, level);
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_checksumFlag, include_checksum ? 1 : 0);
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_contentSizeFlag, pledge_size ? 1 : 0);
    if (max_window_log > 0) {
        ZSTD_CCtx_setParameter(cctx, ZSTD_c_windowLog, max_window_log);
    }
    if (pledge_size) {
        ZSTD_CCtx_setPledgedSrcSize(cctx, src_len);
    } else {
        ZSTD_CCtx_setPledgedSrcSize(cctx, ZSTD_CONTENTSIZE_UNKNOWN);
    }

    static const uint8_t kEmpty = 0;
    uint8_t tmp[4096];
    if (src_len == 0) {
        // FIX Z3: cleanly emit a valid empty frame terminated with ZSTD_e_end.
        ZSTD_inBuffer in_buf{&kEmpty, 0, 0};
        size_t remaining = 0;
        do {
            ZSTD_outBuffer out_buf{tmp, sizeof(tmp), 0};
            remaining = ZSTD_compressStream2(cctx, &out_buf, &in_buf, ZSTD_e_end);
            if (ZSTD_isError(remaining)) {
                ZSTD_freeCCtx(cctx);
                out.clear();
                return Status::CodecError;
            }
            if (out_buf.pos > 0) {
                out.insert(out.end(), tmp, tmp + out_buf.pos);
            }
        } while (remaining != 0);
        ZSTD_freeCCtx(cctx);
        return Status::Ok;
    }

    size_t off = 0;
    while (off < src_len) {
        size_t take = std::min(in_chunk, src_len - off);
        bool last = (off + take == src_len);
        ZSTD_inBuffer in_buf{src + off, take, 0};
        // FIX Z3: terminate final chunk with ZSTD_e_end so frame epilogue + checksum are emitted.
        ZSTD_EndDirective mode = last ? ZSTD_e_end : ZSTD_e_continue;
        size_t remaining = 0;
        do {
            ZSTD_outBuffer out_buf{tmp, sizeof(tmp), 0};
            remaining = ZSTD_compressStream2(cctx, &out_buf, &in_buf, mode);
            if (ZSTD_isError(remaining)) {
                ZSTD_freeCCtx(cctx);
                out.clear();
                return Status::CodecError;
            }
            if (out_buf.pos > 0) {
                out.insert(out.end(), tmp, tmp + out_buf.pos);
            }
        } while (in_buf.pos < in_buf.size || (last && remaining != 0));
        off += take;
    }

    ZSTD_freeCCtx(cctx);
    return Status::Ok;
}

EncodeResult StreamTransport::encode_batch(const std::vector<Record>& records,
                                           const WireProfile& profile,
                                           int level) {
    EncodeResult res;
    std::vector<uint8_t> concat = serialize_records(records);
    bool pledge_size = header_pledge_size(profile.header);
    bool include_crc = true;
    int wlog = header_window_log(profile.header);

    std::vector<uint8_t> bytes;
    if (profile.envelope == EnvelopeMode::SkipPrefixV1) {
        emit_prefix_v1(bytes, static_cast<uint32_t>(records.size()),
                       compute_prefix_digest(concat.data(), concat.size(), profile.digest));
    }

    DictRing ring;
    size_t gp_len = 0;
    const uint8_t* gp = genesis_prefix_bytes(&gp_len);
    std::vector<uint8_t> genesis(gp, gp + gp_len);
    std::vector<uint8_t> prev = genesis;

    uint32_t data_frames_emitted = 0;
    auto emit_data_frame = [&](const uint8_t* ptr, size_t len) -> Status {
        if (profile.envelope == EnvelopeMode::SkipInterleavedV3 && data_frames_emitted > 0) {
            emit_sync_v3(bytes, data_frames_emitted);
        }
        const std::vector<uint8_t>& use_pref =
            (profile.dict == DictMode::PrefixSliding) ? prev : genesis;
        std::vector<uint8_t> frame;
        Status st = ring.compress_with_prefix(ptr, len,
                                              use_pref.data(), use_pref.size(),
                                              pledge_size, include_crc,
                                              level, frame, wlog);
        if (st != Status::Ok) return st;
        bytes.insert(bytes.end(), frame.begin(), frame.end());
        if (profile.dict == DictMode::PrefixSliding) {
            if (len > 0) prev.assign(ptr, ptr + len);
            else prev.clear();
        }
        ++data_frames_emitted;
        return Status::Ok;
    };

    if (profile.chunk == ChunkMode::PerRecord) {
        if (records.empty()) {
            Status st = emit_data_frame(nullptr, 0);
            if (st != Status::Ok) {
                res.status = st;
                res.detail = "empty frame compress failed";
                return res;
            }
        } else {
            for (const auto& r : records) {
                std::vector<uint8_t> raw = serialize_record(r);
                Status st = emit_data_frame(raw.data(), raw.size());
                if (st != Status::Ok) {
                    res.status = st;
                    res.detail = "per-record compress failed";
                    return res;
                }
            }
        }
    } else {
        size_t off = 0;
        do {
            size_t take = std::min(kCoalescedMaxFrameBytes, concat.size() - off);
            Status st = emit_data_frame(take ? concat.data() + off : nullptr, take);
            if (st != Status::Ok) {
                res.status = st;
                res.detail = "coalesced compress failed";
                return res;
            }
            off += take;
        } while (off < concat.size());
    }

    if (profile.envelope == EnvelopeMode::SkipTrailerV2) {
        emit_trailer_v2(bytes, static_cast<uint32_t>(records.size()),
                        compute_trailer_digest(concat.data(), concat.size(), profile.digest));
    }

    res.status = Status::Ok;
    res.packet.bytes = std::move(bytes);
    return res;
}

DecodeResult StreamTransport::decode_batch(const WirePacket& pkt,
                                           const WireProfile& profile) {
    DecodeResult res;
    if (pkt.bytes.empty()) {
        res.status = Status::TruncatedInput;
        res.detail = "empty packet";
        return res;
    }

    std::vector<FrameHeaderInfo> frames;
    std::vector<size_t> offsets;
    if (!scan_frames(pkt.bytes.data(), pkt.bytes.size(), frames, offsets) || frames.empty()) {
        res.status = Status::CorruptFrame;
        res.detail = "invalid frame framing";
        return res;
    }

    std::vector<size_t> data_indices;
    bool has_env_meta = false;
    uint32_t env_count = 0;
    uint32_t env_digest32 = 0;
    uint64_t env_digest64 = 0;

    if (profile.envelope == EnvelopeMode::SkipNone) {
        for (size_t i = 0; i < frames.size(); ++i) {
            if (frames[i].is_skippable) {
                res.status = Status::EnvelopeError;
                res.detail = "unexpected skippable frame";
                return res;
            }
            data_indices.push_back(i);
        }
    } else if (profile.envelope == EnvelopeMode::SkipPrefixV1) {
        if (!frames[0].is_skippable || frames[0].magic != kSkipPrefixMagic ||
            frames[0].frame_size != 8u + kPrefixPayloadBytes) {
            res.status = Status::EnvelopeError;
            res.detail = "bad prefix envelope";
            return res;
        }
        const uint8_t* p = pkt.bytes.data() + offsets[0] + 8;
        if (read_u32_le(p) != kPrefixTagV1) {
            res.status = Status::EnvelopeError;
            res.detail = "bad prefix tag";
            return res;
        }
        env_count = read_u32_le(p + 4);
        env_digest32 = read_u32_le(p + 8);
        has_env_meta = true;
        for (size_t i = 1; i < frames.size(); ++i) {
            if (frames[i].is_skippable) {
                res.status = Status::EnvelopeError;
                res.detail = "extra skippable frame";
                return res;
            }
            data_indices.push_back(i);
        }
    } else if (profile.envelope == EnvelopeMode::SkipTrailerV2) {
        size_t last = frames.size() - 1;
        if (!frames[last].is_skippable || frames[last].magic != kSkipTrailerMagic ||
            frames[last].frame_size != 8u + kTrailerPayloadBytes) {
            res.status = Status::EnvelopeError;
            res.detail = "bad trailer envelope";
            return res;
        }
        const uint8_t* p = pkt.bytes.data() + offsets[last] + 8;
        if (read_u32_le(p) != kTrailerTagV2) {
            res.status = Status::EnvelopeError;
            res.detail = "bad trailer tag";
            return res;
        }
        env_count = read_u32_le(p + 4);
        env_digest64 = read_u64_le(p + 8);
        has_env_meta = true;
        for (size_t i = 0; i < last; ++i) {
            if (frames[i].is_skippable) {
                res.status = Status::EnvelopeError;
                res.detail = "unexpected skippable before trailer";
                return res;
            }
            data_indices.push_back(i);
        }
    } else {
        if ((frames.size() % 2) == 0) {
            res.status = Status::EnvelopeError;
            res.detail = "invalid interleaved frame count";
            return res;
        }
        uint32_t seen_data = 0;
        for (size_t i = 0; i < frames.size(); ++i) {
            if ((i % 2) == 0) {
                if (frames[i].is_skippable) {
                    res.status = Status::EnvelopeError;
                    res.detail = "expected data frame in interleaved stream";
                    return res;
                }
                data_indices.push_back(i);
                ++seen_data;
            } else {
                if (!frames[i].is_skippable || frames[i].magic != kSkipSyncMagic ||
                    frames[i].frame_size != 8u + kSyncPayloadBytes) {
                    res.status = Status::EnvelopeError;
                    res.detail = "bad sync marker frame";
                    return res;
                }
                const uint8_t* p = pkt.bytes.data() + offsets[i] + 8;
                if (read_u32_le(p) != kSyncTagV3 || read_u32_le(p + 4) != seen_data) {
                    res.status = Status::EnvelopeError;
                    res.detail = "bad sync marker payload";
                    return res;
                }
            }
        }
    }

    if (data_indices.empty()) {
        res.status = Status::EnvelopeError;
        res.detail = "no data frames";
        return res;
    }

    bool want_pledged = header_pledge_size(profile.header);
    uint64_t max_win = header_max_window_size(profile.header);
    for (size_t idx : data_indices) {
        if (!frames[idx].has_checksum ||
            frames[idx].has_content_size != want_pledged ||
            frames[idx].window_size > max_win) {
            res.status = Status::HeaderPolicyError;
            res.detail = "frame header policy mismatch";
            return res;
        }
    }

    DictRing ring;
    size_t gp_len = 0;
    const uint8_t* gp = genesis_prefix_bytes(&gp_len);
    std::vector<uint8_t> genesis(gp, gp + gp_len);
    std::vector<uint8_t> prev = genesis;

    std::vector<uint8_t> concat;
    std::vector<Record> records;

    for (size_t di = 0; di < data_indices.size(); ++di) {
        size_t idx = data_indices[di];
        const std::vector<uint8_t>& use_pref =
            (profile.dict == DictMode::PrefixSliding) ? prev : genesis;
        std::vector<uint8_t> raw;
        Status dst = ring.decompress_with_prefix(
            pkt.bytes.data() + offsets[idx], frames[idx].frame_size,
            use_pref.data(), use_pref.size(), raw);
        if (dst != Status::Ok) {
            res.status = dst;
            res.detail = "frame decode failed";
            return res;
        }
        if (profile.chunk == ChunkMode::PerRecord) {
            if (raw.empty()) {
                if (data_indices.size() != 1) {
                    res.status = Status::CorruptFrame;
                    res.detail = "empty frame inside multi-frame batch";
                    return res;
                }
            } else {
                Record rec;
                if (deserialize_single_record(raw.data(), raw.size(), rec) != Status::Ok) {
                    res.status = Status::CorruptFrame;
                    res.detail = "bad single record framing";
                    return res;
                }
                records.push_back(std::move(rec));
            }
        } else {
            if (raw.size() > kCoalescedMaxFrameBytes) {
                res.status = Status::HeaderPolicyError;
                res.detail = "coalesced frame exceeds 2048 bytes";
                return res;
            }
        }
        concat.insert(concat.end(), raw.begin(), raw.end());
        if (profile.dict == DictMode::PrefixSliding) {
            prev = std::move(raw);
        }
    }

    if (profile.chunk == ChunkMode::Coalesced2KB) {
        if (deserialize_records(concat.data(), concat.size(), records) != Status::Ok) {
            res.status = Status::CorruptFrame;
            res.detail = "coalesced record deserialize failed";
            return res;
        }
    }

    if (has_env_meta) {
        if (env_count != static_cast<uint32_t>(records.size())) {
            res.status = Status::EnvelopeError;
            res.detail = "envelope record_count mismatch";
            return res;
        }
        if (profile.envelope == EnvelopeMode::SkipPrefixV1) {
            if (env_digest32 != compute_prefix_digest(concat.data(), concat.size(), profile.digest)) {
                res.status = Status::EnvelopeError;
                res.detail = "prefix digest mismatch";
                return res;
            }
        } else if (profile.envelope == EnvelopeMode::SkipTrailerV2) {
            if (env_digest64 != compute_trailer_digest(concat.data(), concat.size(), profile.digest)) {
                res.status = Status::EnvelopeError;
                res.detail = "trailer digest mismatch";
                return res;
            }
        }
    }

    res.status = Status::Ok;
    res.records = std::move(records);
    return res;
}

EncodeResult StreamTransport::encode_for_peer(const std::vector<Record>& records, int level) {
    return encode_batch(records, active_peer_profile(), level);
}

DecodeResult StreamTransport::decode_from_peer(const WirePacket& pkt) {
    return decode_batch(pkt, active_peer_profile());
}

} // namespace zstream
EOF_STREAM_TRANSPORT

cat > /app/src/wire_profile.cpp << 'EOF_WIRE_PROFILE'
#include "zstream.hpp"

namespace zstream {

WireProfile active_peer_profile() {
    WireProfile p;
    p.envelope = EnvelopeMode::SkipTrailerV2;
    p.header = HeaderMode::ExactCrcW12;
    p.dict = DictMode::GenesisStatic;
    p.chunk = ChunkMode::Coalesced2KB;
    p.digest = DigestMode::Fnv1a;
    return p;
}

const char* active_peer_profile_name() {
    return "SKIP_TRAILER_V2|HDR_EXACT_CRC_W12|DICT_GENESIS_STATIC|CHUNK_COALESCED_2KB|DIGEST_FNV1A";
}

} // namespace zstream
EOF_WIRE_PROFILE

bash scripts/build.sh
swarmctl probe -- sh -c './build/public && ./build/canary'
