#include "zstream.hpp"

#include "zstd.h"

#include <algorithm>
#include <cstring>

namespace zstream {

namespace {

static bool is_baseline_profile(const WireProfile& p) {
    return p.envelope == EnvelopeMode::SkipNone &&
           p.header == HeaderMode::StreamCrcW14 &&
           p.dict == DictMode::GenesisStatic &&
           p.chunk == ChunkMode::Coalesced2KB &&
           p.digest == DigestMode::Fnv1a;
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
    // BUG Z3: wrongly rejects 0-byte frames instead of producing a valid empty zstd frame.
    if (src == nullptr || src_len == 0 || in_chunk == 0) return Status::InvalidArg;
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
    }

    uint8_t tmp[4096];
    size_t off = 0;
    while (off < src_len) {
        size_t take = std::min(in_chunk, src_len - off);
        bool last = (off + take == src_len);
        ZSTD_inBuffer in_buf{src + off, take, 0};
        // BUG Z3: uses ZSTD_e_flush instead of ZSTD_e_end on the final chunk, leaving frame unterminated.
        ZSTD_EndDirective mode = last ? ZSTD_e_flush : ZSTD_e_continue;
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
    if (!is_baseline_profile(profile)) {
        // Starter skeleton only implements the baseline default profile.
        // Implement all 5 dimensions (96 modes) per docs/SPEC.md Section 4.
        res.status = Status::InvalidArg;
        res.detail = "unsupported profile in starter baseline; implement docs/SPEC.md Section 4";
        return res;
    }

    std::vector<uint8_t> concat = serialize_records(records);
    std::vector<uint8_t> bytes;

    DictRing ring;
    size_t gp_len = 0;
    const uint8_t* gp = genesis_prefix_bytes(&gp_len);

    size_t off = 0;
    do {
        size_t take = std::min(kCoalescedMaxFrameBytes, concat.size() - off);
        std::vector<uint8_t> frame;
        Status st = ring.compress_with_prefix(take ? concat.data() + off : nullptr, take,
                                              gp, gp_len,
                                              /*pledge_size=*/false, /*include_checksum=*/true,
                                              level, frame, kWindowLogW14);
        if (st != Status::Ok) {
            res.status = st;
            res.detail = "baseline coalesced compress failed";
            return res;
        }
        bytes.insert(bytes.end(), frame.begin(), frame.end());
        off += take;
    } while (off < concat.size());

    res.status = Status::Ok;
    res.packet.bytes = std::move(bytes);
    return res;
}

DecodeResult StreamTransport::decode_batch(const WirePacket& pkt,
                                           const WireProfile& profile) {
    DecodeResult res;
    if (!is_baseline_profile(profile)) {
        // Starter skeleton only implements the baseline default profile.
        // Implement all 5 dimensions (96 modes) per docs/SPEC.md Section 4.
        res.status = Status::InvalidArg;
        res.detail = "unsupported profile in starter baseline; implement docs/SPEC.md Section 4";
        return res;
    }

    if (pkt.bytes.empty()) {
        res.status = Status::TruncatedInput;
        res.detail = "empty packet";
        return res;
    }

    DictRing ring;
    size_t gp_len = 0;
    const uint8_t* gp = genesis_prefix_bytes(&gp_len);

    std::vector<uint8_t> concat;
    size_t off = 0;
    while (off < pkt.bytes.size()) {
        FrameHeaderInfo hi;
        if (FrameCodec::inspect_frame_header(pkt.bytes.data() + off, pkt.bytes.size() - off, hi) != Status::Ok) {
            res.status = Status::CorruptFrame;
            res.detail = "invalid frame framing";
            return res;
        }
        if (hi.is_skippable) {
            res.status = Status::EnvelopeError;
            res.detail = "unexpected skippable frame";
            return res;
        }
        if (!hi.has_checksum || hi.has_content_size || hi.window_size > kWindowSizeW14) {
            res.status = Status::HeaderPolicyError;
            res.detail = "baseline header policy mismatch";
            return res;
        }
        std::vector<uint8_t> raw;
        Status st = ring.decompress_with_prefix(
            pkt.bytes.data() + off, hi.frame_size, gp, gp_len, raw);
        if (st != Status::Ok) {
            res.status = st;
            res.detail = "frame decode failed";
            return res;
        }
        if (raw.size() > kCoalescedMaxFrameBytes) {
            res.status = Status::HeaderPolicyError;
            res.detail = "coalesced frame exceeds 2048 bytes";
            return res;
        }
        concat.insert(concat.end(), raw.begin(), raw.end());
        off += hi.frame_size;
    }

    std::vector<Record> records;
    if (deserialize_records(concat.data(), concat.size(), records) != Status::Ok) {
        res.status = Status::CorruptFrame;
        res.detail = "coalesced record deserialize failed";
        return res;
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
