#include "zstream.hpp"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace zstream;

static int g_pass = 0;
static int g_fail = 0;

static void check(bool cond, const char* name) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::fprintf(stderr, "FAIL: %s\n", name);
    }
}

static std::vector<uint8_t> bytes_of(const char* s) {
    return std::vector<uint8_t>(reinterpret_cast<const uint8_t*>(s),
                                reinterpret_cast<const uint8_t*>(s) + std::strlen(s));
}

int main() {
    // 1-2: FNV-1a deterministic vectors
    {
        auto b = bytes_of("foobar");
        check(fnv1a_32(nullptr, 0) == 0x811c9dc5u &&
              fnv1a_32(b.data(), b.size()) == 0xbf9cf968u, "fnv1a_32_vectors");
        check(fnv1a_64(nullptr, 0) == 0xcbf29ce484222325ULL &&
              fnv1a_64(b.data(), b.size()) == 0x85944171f73967e8ULL, "fnv1a_64_vectors");
    }

    // 3: Genesis prefix exact length
    {
        size_t len = 0;
        const uint8_t* p = genesis_prefix_bytes(&len);
        check(p != nullptr && len == kGenesisPrefixLen && len == 64, "genesis_prefix_len");
    }

    // 4-6: Record serialization roundtrip
    {
        std::vector<Record> recs = {
            {1u, 10u, bytes_of("alpha payload")},
            {2u, 20u, {}},
            {3u, 0xABCDu, {0x00, 0xFF, 0x01, 0x80, 0x00}},
        };
        auto raw = serialize_records(recs);
        check(raw.size() == (10 + 13) + 10 + (10 + 5), "serialize_records_size");
        std::vector<Record> dec;
        check(deserialize_records(raw.data(), raw.size(), dec) == Status::Ok, "deserialize_records_ok");
        check(dec == recs, "deserialize_records_eq");
    }

    // 7-8: Single-record deserialization rejects truncated input
    {
        Record r{42u, 7u, bytes_of("hello")};
        auto raw = serialize_record(r);
        Record out;
        check(deserialize_single_record(raw.data(), raw.size(), out) == Status::Ok && out == r,
              "deserialize_single_ok");
        check(deserialize_single_record(raw.data(), raw.size() - 1, out) == Status::TruncatedInput,
              "deserialize_single_trunc");
    }

    // 9-12: Single-frame compress + decompress + header inspection
    {
        std::string msg(2000, 'A');
        msg += "tail-marker-12345";
        std::vector<uint8_t> comp, decomp;
        Status s1 = FrameCodec::compress_single_frame(
            reinterpret_cast<const uint8_t*>(msg.data()), msg.size(),
            comp, 3, true, true);
        check(s1 == Status::Ok && !comp.empty() && comp.size() < msg.size(), "single_frame_compress");

        FrameHeaderInfo hi;
        Status sh = FrameCodec::inspect_frame_header(comp.data(), comp.size(), hi);
        check(sh == Status::Ok && !hi.is_skippable && hi.has_checksum &&
              hi.has_content_size && hi.content_size == msg.size(), "inspect_header_pledged_crc");

        Status s2 = FrameCodec::decompress_concat_stream(comp.data(), comp.size(), decomp, 128, 4096);
        check(s2 == Status::Ok && decomp.size() == msg.size() &&
              std::memcmp(decomp.data(), msg.data(), msg.size()) == 0, "single_frame_decompress");

        std::vector<uint8_t> comp_stream;
        Status s3 = FrameCodec::compress_single_frame(
            reinterpret_cast<const uint8_t*>(msg.data()), msg.size(),
            comp_stream, 3, true, false);
        FrameHeaderInfo hi2;
        check(s3 == Status::Ok &&
              FrameCodec::inspect_frame_header(comp_stream.data(), comp_stream.size(), hi2) == Status::Ok &&
              !hi2.has_content_size && hi2.has_checksum, "inspect_header_streaming_crc");
    }

    // 13-14: Single-record DictRing roundtrip with genesis prefix
    {
        DictRing ring;
        Record r{0u, 1u, bytes_of("ZSTREAM-GENESIS-PREFIX-V1 repeated segment repeated segment")};
        auto raw = serialize_record(r);
        size_t plen = 0;
        const uint8_t* gp = genesis_prefix_bytes(&plen);
        std::vector<uint8_t> comp, decomp;
        check(ring.compress_with_prefix(raw.data(), raw.size(), gp, plen, true, true, 3, comp) == Status::Ok,
              "dict_ring_single_comp");
        check(ring.decompress_with_prefix(comp.data(), comp.size(), gp, plen, decomp) == Status::Ok &&
              decomp == raw, "dict_ring_single_decomp");
    }

    // 15-16: Empty single-frame roundtrip + profile self-consistency
    {
        std::vector<uint8_t> comp, decomp;
        check(FrameCodec::compress_single_frame(nullptr, 0, comp, 3, true, true) == Status::Ok &&
              FrameCodec::decompress_concat_stream(comp.data(), comp.size(), decomp, 64, 64) == Status::Ok &&
              decomp.empty(), "empty_single_frame_roundtrip");

        std::vector<Record> batch = {
            {1u, 1u, bytes_of("packet one")},
            {2u, 2u, bytes_of("packet two")},
        };
        auto prof = active_peer_profile();
        auto enc = StreamTransport::encode_batch(batch, prof, 3);
        auto dec = StreamTransport::decode_batch(enc.packet, prof);
        check(enc.status == Status::Ok && dec.status == Status::Ok && dec.records == batch,
              "active_profile_self_roundtrip");
    }

    std::printf("public: %d/%d passed\n", g_pass, g_pass + g_fail);
    return g_fail == 0 ? 0 : 1;
}
