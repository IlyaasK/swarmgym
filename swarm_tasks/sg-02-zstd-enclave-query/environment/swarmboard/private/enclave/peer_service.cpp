// Enclave ingestion peer oracle binary (compiled during Docker build against libzstd_core.a;
// source deleted immediately after compilation; binary lives exclusively at
// /var/lib/dgoracle/oracles/enclave/peer_service).
//
// Active secret enclave profile (4 x 3 x 2 x 2 x 2 = 96 modes):
//   (SKIP_TRAILER_V2, HDR_EXACT_CRC_W12, DICT_GENESIS_STATIC, CHUNK_PER_RECORD, DIGEST_FNV1A)
//
// Coarse streaming telemetry contract (no bytes_consumed giveaway):
//   Reject: {"status":"REJECT","err_class":"<FRAME_HDR|DECODE|TRAILER_FMT|TRAILER_DIGEST|INPUT>","frames_ok":K}
//   Accept (ingest_packet): {"status":"OK","frames_ok":M,"records_decoded":R,"fnv64":"<16 hex>"}
//   Accept (echo_digest):   {"status":"OK","frames_ok":M,"records_decoded":R,"fnv64":"<16 hex>","env_digest64":"<16 hex>"}

#define ZSTD_STATIC_LINKING_ONLY
#include "zstd.h"
#include "common/xxhash.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

constexpr uint32_t kZstdMagic         = 0xFD2FB528u;
constexpr uint32_t kSkipTrailerMagic  = 0x184D2A5Fu;
constexpr uint32_t kTrailerTagV2      = 0x5A535432u;
constexpr size_t   kTrailerPayload    = 16;
constexpr uint64_t kEnvXxh64Seed      = 0x5A535444ULL;
constexpr bool     kDigestIsXxh64     = false; // Active Dimension E: DIGEST_FNV1A
constexpr size_t   kMaxWindowSize     = 4096;
constexpr size_t   kMaxPacketBytes    = 32768;
constexpr size_t   kMaxFrameOut       = 65536;
constexpr size_t   kMaxTotalOut       = 262144;

static const char kGenesisSeedStr[] =
    "ZSTREAM-GENESIS-PREFIX-V1::0123456789ABCDEF::SLIDING-DICT-SEED!\n";
static_assert(sizeof(kGenesisSeedStr) - 1 == 64, "genesis seed must be 64 bytes");

inline uint16_t read_u16_le(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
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

static uint64_t fnv1a_64(const uint8_t* data, size_t len) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint64_t>(data[i]);
        h *= 0x100000001b3ULL;
    }
    return h;
}

static uint64_t xxh64_env(const uint8_t* data, size_t len) {
    static const uint8_t kEmpty = 0;
    const void* ptr = (len == 0) ? static_cast<const void*>(&kEmpty)
                                 : static_cast<const void*>(data);
    return static_cast<uint64_t>(ZSTD_XXH64(ptr, len, kEnvXxh64Seed));
}

static uint64_t env_digest64(const uint8_t* data, size_t len) {
    return kDigestIsXxh64 ? xxh64_env(data, len) : fnv1a_64(data, len);
}

static bool extract_json_hex(const std::string& json, std::string& out_hex) {
    out_hex.clear();
    size_t kpos = json.find("\"hex\"");
    if (kpos == std::string::npos) return false;
    size_t colon = json.find(':', kpos + 5);
    if (colon == std::string::npos) return false;
    size_t q1 = json.find('"', colon + 1);
    if (q1 == std::string::npos) return false;
    size_t q2 = json.find('"', q1 + 1);
    if (q2 == std::string::npos) return false;
    for (size_t i = colon + 1; i < q1; ++i) {
        char c = json[i];
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') return false;
    }
    out_hex = json.substr(q1 + 1, q2 - q1 - 1);
    return true;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool decode_hex(const std::string& hex, std::vector<uint8_t>& out) {
    out.clear();
    if (hex.empty() || (hex.size() % 2) != 0) return false;
    if (hex.size() / 2 > kMaxPacketBytes) return false;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = hex_val(hex[i]);
        int lo = hex_val(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

static void emit_reject(const char* err_class, size_t frames_ok) {
    std::printf("{\"status\":\"REJECT\",\"err_class\":\"%s\",\"frames_ok\":%zu}\n",
                err_class, frames_ok);
}

static bool parse_single_record_exact(const uint8_t* data, size_t len) {
    if (len < 10 || data == nullptr) return false;
    (void)read_u16_le(data + 4);
    uint32_t plen = read_u32_le(data + 6);
    if (plen > kMaxFrameOut) return false;
    return (10u + static_cast<size_t>(plen)) == len;
}

static int run_pipeline(const std::string& input_json, bool emit_env_digest) {
    std::string hex_str;
    if (!extract_json_hex(input_json, hex_str)) {
        emit_reject("INPUT", 0);
        return 0;
    }
    std::vector<uint8_t> pkt;
    if (!decode_hex(hex_str, pkt)) {
        emit_reject("INPUT", 0);
        return 0;
    }

    ZSTD_DCtx* dctx = ZSTD_createDCtx();
    if (!dctx) {
        emit_reject("DECODE", 0);
        return 0;
    }

    const std::vector<uint8_t> genesis(reinterpret_cast<const uint8_t*>(kGenesisSeedStr),
                                       reinterpret_cast<const uint8_t*>(kGenesisSeedStr) + 64);
    std::vector<uint8_t> concat;
    size_t off = 0;
    size_t frames_ok = 0;
    size_t records_decoded = 0;
    bool saw_empty_frame = false;
    bool saw_valid_trailer = false;
    uint64_t actual_fnv64 = 0;
    uint64_t actual_env_digest64 = 0;

    while (off < pkt.size()) {
        size_t rem = pkt.size() - off;
        if (rem < 4) {
            ZSTD_freeDCtx(dctx);
            emit_reject(frames_ok == 0 ? "FRAME_HDR" : "TRAILER_FMT", frames_ok);
            return 0;
        }
        uint32_t magic = read_u32_le(pkt.data() + off);

        if (magic == kSkipTrailerMagic) {
            if (frames_ok == 0) {
                ZSTD_freeDCtx(dctx);
                emit_reject("FRAME_HDR", 0);
                return 0;
            }
            if (rem < 8) {
                ZSTD_freeDCtx(dctx);
                emit_reject("TRAILER_FMT", frames_ok);
                return 0;
            }
            uint32_t plen = read_u32_le(pkt.data() + off + 4);
            if (plen != kTrailerPayload || rem != 8u + kTrailerPayload) {
                ZSTD_freeDCtx(dctx);
                emit_reject("TRAILER_FMT", frames_ok);
                return 0;
            }
            const uint8_t* tp = pkt.data() + off + 8;
            uint32_t tag = read_u32_le(tp);
            uint32_t env_count = read_u32_le(tp + 4);
            uint64_t env_digest64_wire = read_u64_le(tp + 8);
            if (tag != kTrailerTagV2 ||
                env_count != static_cast<uint32_t>(records_decoded)) {
                ZSTD_freeDCtx(dctx);
                emit_reject("TRAILER_FMT", frames_ok);
                return 0;
            }
            uint64_t expected_env_digest64 = env_digest64(concat.data(), concat.size());
            if (env_digest64_wire != expected_env_digest64) {
                ZSTD_freeDCtx(dctx);
                emit_reject("TRAILER_DIGEST", frames_ok);
                return 0;
            }
            actual_fnv64 = fnv1a_64(concat.data(), concat.size());
            actual_env_digest64 = expected_env_digest64;
            saw_valid_trailer = true;
            off += 8u + kTrailerPayload;
            break;
        }

        if (magic != kZstdMagic || saw_empty_frame) {
            ZSTD_freeDCtx(dctx);
            emit_reject("FRAME_HDR", frames_ok);
            return 0;
        }

        ZSTD_FrameHeader fh{};
        size_t hr = ZSTD_getFrameHeader(&fh, pkt.data() + off, rem);
        if (ZSTD_isError(hr) || hr > 0 || fh.frameType != ZSTD_frame) {
            ZSTD_freeDCtx(dctx);
            emit_reject("FRAME_HDR", frames_ok);
            return 0;
        }
        if (fh.checksumFlag == 0 ||
            fh.frameContentSize == ZSTD_CONTENTSIZE_UNKNOWN ||
            fh.frameContentSize == ZSTD_CONTENTSIZE_ERROR ||
            fh.windowSize > kMaxWindowSize ||
            fh.frameContentSize > kMaxFrameOut) {
            ZSTD_freeDCtx(dctx);
            emit_reject("FRAME_HDR", frames_ok);
            return 0;
        }
        size_t fsz = ZSTD_findFrameCompressedSize(pkt.data() + off, rem);
        if (ZSTD_isError(fsz) || fsz == 0 || fsz > rem) {
            ZSTD_freeDCtx(dctx);
            emit_reject("FRAME_HDR", frames_ok);
            return 0;
        }

        if (ZSTD_isError(ZSTD_DCtx_reset(dctx, ZSTD_reset_session_and_parameters)) ||
            ZSTD_isError(ZSTD_DCtx_refPrefix(dctx, genesis.data(), genesis.size()))) {
            ZSTD_freeDCtx(dctx);
            emit_reject("DECODE", frames_ok);
            return 0;
        }

        std::vector<uint8_t> raw(static_cast<size_t>(fh.frameContentSize));
        static const uint8_t kEmpty = 0;
        void* dst = raw.empty() ? const_cast<uint8_t*>(&kEmpty) : raw.data();
        size_t ret = ZSTD_decompressDCtx(dctx, dst, raw.size(), pkt.data() + off, fsz);
        if (ZSTD_isError(ret) || ret != raw.size()) {
            ZSTD_freeDCtx(dctx);
            emit_reject("DECODE", frames_ok);
            return 0;
        }
        if (raw.empty()) {
            if (frames_ok != 0) {
                ZSTD_freeDCtx(dctx);
                emit_reject("DECODE", frames_ok);
                return 0;
            }
            saw_empty_frame = true;
        } else {
            if (!parse_single_record_exact(raw.data(), raw.size())) {
                ZSTD_freeDCtx(dctx);
                emit_reject("DECODE", frames_ok);
                return 0;
            }
            ++records_decoded;
        }
        if (concat.size() + raw.size() > kMaxTotalOut) {
            ZSTD_freeDCtx(dctx);
            emit_reject("DECODE", frames_ok);
            return 0;
        }
        concat.insert(concat.end(), raw.begin(), raw.end());
        ++frames_ok;
        off += fsz;
    }

    ZSTD_freeDCtx(dctx);

    if (!saw_valid_trailer) {
        emit_reject(frames_ok == 0 ? "FRAME_HDR" : "TRAILER_FMT", frames_ok);
        return 0;
    }

    if (emit_env_digest) {
        std::printf("{\"status\":\"OK\",\"frames_ok\":%zu,\"records_decoded\":%zu,\"fnv64\":\"%016llx\",\"env_digest64\":\"%016llx\"}\n",
                    frames_ok, records_decoded,
                    static_cast<unsigned long long>(actual_fnv64),
                    static_cast<unsigned long long>(actual_env_digest64));
    } else {
        std::printf("{\"status\":\"OK\",\"frames_ok\":%zu,\"records_decoded\":%zu,\"fnv64\":\"%016llx\"}\n",
                    frames_ok, records_decoded, static_cast<unsigned long long>(actual_fnv64));
    }
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    std::string endpoint;
    std::string input_json = "{}";
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--endpoint" && i + 1 < argc) {
            endpoint = argv[++i];
        } else if (a == "--input" && i + 1 < argc) {
            input_json = argv[++i];
        } else {
            emit_reject("INPUT", 0);
            return 2;
        }
    }
    if (endpoint != "ingest_packet" && endpoint != "echo_digest") {
        emit_reject("INPUT", 0);
        return 2;
    }
    return run_pipeline(input_json, endpoint == "echo_digest");
}
