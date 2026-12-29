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

    std::vector<uint8_t> tmp(out_chunk);
    size_t off = 0;
    size_t last_ret = 1;

    while (off < src_len) {
        // BUG Z4: manual skippable pre-check wrongly rejects 0-byte skippable frames
        // and leaves last_ret unchanged for skippable-only / trailing-skippable streams.
        if (src_len - off >= 8) {
            uint32_t m = read_u32_le(src + off);
            if (m >= 0x184D2A50u && m <= 0x184D2A5Fu) {
                uint32_t sz = read_u32_le(src + off + 4);
                if (sz == 0 || static_cast<size_t>(sz) > src_len - off - 8) {
                    ZSTD_freeDCtx(dctx);
                    out.clear();
                    return Status::CorruptFrame;
                }
                off += 8u + static_cast<size_t>(sz);
                continue;
            }
        }
        size_t take = std::min(in_chunk, src_len - off);
        ZSTD_inBuffer in_buf{src + off, take, 0};
        ZSTD_outBuffer out_buf{tmp.data(), tmp.size(), 0};
        size_t ret = ZSTD_decompressStream(dctx, &out_buf, &in_buf);
        if (ZSTD_isError(ret)) {
            ZSTD_freeDCtx(dctx);
            out.clear();
            return Status::CorruptFrame;
        }
        if (out_buf.pos > 0) {
            out.insert(out.end(), tmp.data(), tmp.data() + out_buf.pos);
        }
        off += in_buf.pos;
        last_ret = ret;
        // BUG Z1: stops after the first frame finishes and does not drain buffered output!
        if (ret == 0) {
            break;
        }
        if (in_buf.pos == 0 && out_buf.pos == 0) {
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
