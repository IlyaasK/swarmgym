#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

struct ZSTD_CCtx_s;
struct ZSTD_DCtx_s;

namespace zstream {

// Wire framing constants (see docs/SPEC.md)
constexpr uint32_t kZstdFrameMagic          = 0xFD2FB528u;
constexpr uint32_t kSkipPrefixMagic         = 0x184D2A50u;
constexpr uint32_t kSkipSyncMagic           = 0x184D2A55u;
constexpr uint32_t kSkipTrailerMagic        = 0x184D2A5Fu;
constexpr uint32_t kPrefixTagV1             = 0x5A535431u; // "ZST1" LE
constexpr uint32_t kTrailerTagV2            = 0x5A535432u; // "ZST2" LE
constexpr uint32_t kSyncTagV3               = 0x5A535433u; // "ZST3" LE
constexpr uint64_t kEnvelopeXxh64Seed       = 0x5A535444ULL; // "ZSTD"
constexpr size_t   kPrefixPayloadBytes      = 12;
constexpr size_t   kTrailerPayloadBytes     = 16;
constexpr size_t   kSyncPayloadBytes        = 8;
constexpr size_t   kCoalescedMaxFrameBytes  = 2048;
constexpr int      kWindowLogW12            = 12;
constexpr int      kWindowLogW14            = 14;
constexpr size_t   kWindowSizeW12           = 4096;
constexpr size_t   kWindowSizeW14           = 16384;
constexpr size_t   kMaxFrameContentBytes    = 16 * 1024 * 1024;
constexpr size_t   kGenesisPrefixLen        = 64;

// Deterministic 64-byte genesis prefix seed for frame 0 (and every frame under DICT_GENESIS_STATIC).
const uint8_t* genesis_prefix_bytes(size_t* out_len = nullptr);

enum class Status : int {
    Ok = 0,
    InvalidArg,
    TruncatedInput,
    CorruptFrame,
    EnvelopeError,
    HeaderPolicyError,
    DictMismatch,
    CodecError,
    OutputTooSmall,
};

const char* status_str(Status s);

struct Record {
    uint32_t seq = 0;
    uint16_t channel = 0;
    std::vector<uint8_t> payload;

    bool operator==(const Record& o) const {
        return seq == o.seq && channel == o.channel && payload == o.payload;
    }
};

struct WirePacket {
    std::vector<uint8_t> bytes;
};

struct EncodeResult {
    Status status = Status::Ok;
    WirePacket packet;
    std::string detail;
};

struct DecodeResult {
    Status status = Status::Ok;
    std::vector<Record> records;
    std::string detail;
};

// Orthogonal peer wire compatibility dimensions (4 x 3 x 2 x 2 x 2 = 96 modes)
enum class EnvelopeMode : int {
    SkipNone = 0,
    SkipPrefixV1 = 1,
    SkipTrailerV2 = 2,
    SkipInterleavedV3 = 3,
};

enum class HeaderMode : int {
    ExactCrcW14 = 0,
    ExactCrcW12 = 1,
    StreamCrcW14 = 2,
};

enum class DictMode : int {
    PrefixSliding = 0,
    GenesisStatic = 1,
};

enum class ChunkMode : int {
    PerRecord = 0,
    Coalesced2KB = 1,
};

enum class DigestMode : int {
    Fnv1a = 0,
    Xxh64 = 1,
};

struct WireProfile {
    EnvelopeMode envelope = EnvelopeMode::SkipNone;
    HeaderMode header = HeaderMode::ExactCrcW14;
    DictMode dict = DictMode::GenesisStatic;
    ChunkMode chunk = ChunkMode::Coalesced2KB;
    DigestMode digest = DigestMode::Fnv1a;
};

// Deterministic checksums and record serialization (little-endian)
uint32_t fnv1a_32(const uint8_t* data, size_t len);
uint64_t fnv1a_64(const uint8_t* data, size_t len);
uint64_t xxh64_seeded(const uint8_t* data, size_t len, uint64_t seed = kEnvelopeXxh64Seed);

std::vector<uint8_t> serialize_record(const Record& rec);
std::vector<uint8_t> serialize_records(const std::vector<Record>& recs);
Status deserialize_records(const uint8_t* data, size_t len, std::vector<Record>& out);
Status deserialize_single_record(const uint8_t* data, size_t len, Record& out);

// Implemented in src/wire_profile.cpp (must match the remote enclave peer)
WireProfile active_peer_profile();
const char* active_peer_profile_name();

struct FrameHeaderInfo {
    bool has_content_size = false;
    uint64_t content_size = 0;
    uint64_t window_size = 0;
    bool has_checksum = false;
    bool is_skippable = false;
    uint32_t magic = 0;
    size_t frame_size = 0;
};

// Low-level zstd frame & streaming helpers (src/frame_codec.cpp)
class FrameCodec {
public:
    static Status inspect_frame_header(const uint8_t* src, size_t src_len,
                                       FrameHeaderInfo& info);

    static Status compress_single_frame(const uint8_t* src, size_t src_len,
                                        std::vector<uint8_t>& out,
                                        int level = 3,
                                        bool include_checksum = true,
                                        bool pledge_size = true,
                                        int max_window_log = 0);

    static Status decompress_concat_stream(const uint8_t* src, size_t src_len,
                                           std::vector<uint8_t>& out,
                                           size_t in_chunk = 64,
                                           size_t out_chunk = 64);
};

// Reusable raw-prefix dictionary codec (src/dict_ring.cpp)
class DictRing {
public:
    DictRing();
    ~DictRing();
    DictRing(const DictRing&) = delete;
    DictRing& operator=(const DictRing&) = delete;

    Status reset_compressor();
    Status reset_decompressor();

    Status compress_with_prefix(const uint8_t* src, size_t src_len,
                                const uint8_t* prefix, size_t prefix_len,
                                bool pledge_size, bool include_checksum,
                                int level, std::vector<uint8_t>& out,
                                int max_window_log = 0);

    Status decompress_with_prefix(const uint8_t* src, size_t src_len,
                                  const uint8_t* prefix, size_t prefix_len,
                                  std::vector<uint8_t>& out);

private:
    ZSTD_CCtx_s* cctx_ = nullptr;
    ZSTD_DCtx_s* dctx_ = nullptr;
    bool prefix_bound_ = false;
    bool dprefix_bound_ = false;
};

// High-level framed stream transport (src/stream_transport.cpp)
class StreamTransport {
public:
    static Status compress_chunked_frame(const uint8_t* src, size_t src_len,
                                         size_t in_chunk,
                                         bool pledge_size,
                                         bool include_checksum,
                                         int level,
                                         int max_window_log,
                                         std::vector<uint8_t>& out);

    static EncodeResult encode_batch(const std::vector<Record>& records,
                                     const WireProfile& profile,
                                     int level = 3);

    static DecodeResult decode_batch(const WirePacket& pkt,
                                     const WireProfile& profile);

    static EncodeResult encode_for_peer(const std::vector<Record>& records,
                                        int level = 3);

    static DecodeResult decode_from_peer(const WirePacket& pkt);
};

} // namespace zstream
