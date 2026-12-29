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
    ZSTD_CCtx_reset(cctx_, ZSTD_reset_session_and_parameters);
    prefix_bound_ = false;
    return Status::Ok;
}

Status DictRing::reset_decompressor() {
    if (!dctx_) return Status::CodecError;
    ZSTD_DCtx_reset(dctx_, ZSTD_reset_session_and_parameters);
    dprefix_bound_ = false;
    return Status::Ok;
}

Status DictRing::compress_with_prefix(const uint8_t* src, size_t src_len,
                                      const uint8_t* prefix, size_t prefix_len,
                                      bool pledge_size, bool include_checksum,
                                      int level, std::vector<uint8_t>& out,
                                      int max_window_log) {
    out.clear();
    if (!cctx_) return Status::CodecError;
    if (src_len > 0 && src == nullptr) return Status::InvalidArg;
    if (src_len > kMaxFrameContentBytes) return Status::InvalidArg;

    // BUG Z2: forgets ZSTD_CCtx_reset(cctx_, ZSTD_reset_session_and_parameters) and caches
    // prefix_bound_ so subsequent frames reuse stale pledged-size/session state and skip
    // binding the new prefix.
    // BUG Z5: only updates ZSTD_c_windowLog when max_window_log > 0 without resetting
    // parameters, so a prior call's windowLog leaks across subsequent calls.
    ZSTD_CCtx_setParameter(cctx_, ZSTD_c_compressionLevel, level);
    ZSTD_CCtx_setParameter(cctx_, ZSTD_c_checksumFlag, include_checksum ? 1 : 0);
    ZSTD_CCtx_setParameter(cctx_, ZSTD_c_contentSizeFlag, pledge_size ? 1 : 0);
    if (max_window_log > 0) {
        ZSTD_CCtx_setParameter(cctx_, ZSTD_c_windowLog, max_window_log);
    }
    if (pledge_size) {
        ZSTD_CCtx_setPledgedSrcSize(cctx_, src_len);
    }
    if (!prefix_bound_ && prefix != nullptr && prefix_len > 0) {
        ZSTD_CCtx_refPrefix(cctx_, prefix, prefix_len);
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

    // BUG Z2: omits ZSTD_DCtx_reset and skips rebinding prefix after the first frame.
    if (!dprefix_bound_ && prefix != nullptr && prefix_len > 0) {
        ZSTD_DCtx_refPrefix(dctx_, prefix, prefix_len);
        dprefix_bound_ = true;
    }

    uint8_t tmp[4096];
    ZSTD_inBuffer in_buf{src, src_len, 0};
    size_t last_ret = 1;
    while (in_buf.pos < in_buf.size || last_ret > 0) {
        ZSTD_outBuffer out_buf{tmp, sizeof(tmp), 0};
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
        if (ret == 0) break;
        if (out_buf.pos == 0 && in_buf.pos == in_buf.size) {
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
