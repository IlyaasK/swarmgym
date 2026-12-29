#include "zstream.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace zstream;

// Canary tests for the 3 local streaming & context-reuse defects (independent of peer wire profile).
int main() {
    int passed = 0;
    int total = 3;

    // Canary 1 (Z1): Concatenated multi-frame decode with tiny 17-byte input/output chunks
    {
        std::vector<uint8_t> stream;
        std::vector<uint8_t> expected;
        for (int i = 0; i < 4; ++i) {
            std::string chunk = "frame-" + std::to_string(i) + ":";
            chunk.append(180 + i * 37, static_cast<char>('a' + i));
            std::vector<uint8_t> frame;
            if (FrameCodec::compress_single_frame(
                    reinterpret_cast<const uint8_t*>(chunk.data()), chunk.size(),
                    frame, 3, true, true) != Status::Ok) {
                std::fprintf(stderr, "CANARY1 FAIL: compress frame %d failed\n", i);
                goto c1_done;
            }
            stream.insert(stream.end(), frame.begin(), frame.end());
            expected.insert(expected.end(), chunk.begin(), chunk.end());
        }
        {
            std::vector<uint8_t> out;
            Status st = FrameCodec::decompress_concat_stream(stream.data(), stream.size(), out, 17, 17);
            if (st == Status::Ok && out == expected) {
                ++passed;
                std::printf("CANARY1 PASS: concat multi-frame + 17B chunk drain\n");
            } else {
                std::fprintf(stderr, "CANARY1 FAIL: status=%s got=%zu expected=%zu\n",
                             status_str(st), out.size(), expected.size());
            }
        }
    }
c1_done:

    // Canary 2 (Z2): DictRing multi-record prefix reuse & reset hygiene (including post-error reuse)
    {
        DictRing comp_ring;
        DictRing decomp_ring;
        size_t gp_len = 0;
        const uint8_t* gp = genesis_prefix_bytes(&gp_len);
        std::vector<uint8_t> prev_prefix(gp, gp + gp_len);
        std::vector<uint8_t> shared_block(512);
        for (size_t k = 0; k < shared_block.size(); ++k) {
            shared_block[k] = static_cast<uint8_t>((k * 73u + 19u) & 0xFFu);
        }
        bool ok = true;
        for (uint32_t i = 0; i < 5; ++i) {
            std::vector<uint8_t> p = shared_block;
            p.push_back(static_cast<uint8_t>('A' + i));
            p.push_back(static_cast<uint8_t>(i * 13u));
            Record r{i, static_cast<uint16_t>(i + 1), std::move(p)};
            auto raw = serialize_record(r);
            std::vector<uint8_t> comp, decomp, fresh_decomp;
            if (comp_ring.compress_with_prefix(raw.data(), raw.size(),
                                               prev_prefix.data(), prev_prefix.size(),
                                               true, true, 3, comp) != Status::Ok) {
                std::fprintf(stderr, "CANARY2 FAIL: compress rec %u failed\n", i);
                ok = false;
                break;
            }
            // Frame i >= 1 MUST actually leverage the previous record's 512-byte pseudo-random prefix!
            if (i >= 1 && comp.size() >= raw.size() / 2) {
                std::fprintf(stderr, "CANARY2 FAIL: rec %u did not use sliding prefix (comp=%zu raw=%zu)\n",
                             i, comp.size(), raw.size());
                ok = false;
                break;
            }
            // Cross-check with a brand-new DictRing (never previously bound)
            {
                DictRing fresh;
                Status fst = fresh.decompress_with_prefix(comp.data(), comp.size(),
                                                          prev_prefix.data(), prev_prefix.size(),
                                                          fresh_decomp);
                if (fst != Status::Ok || fresh_decomp != raw) {
                    std::fprintf(stderr, "CANARY2 FAIL: rec %u fresh-prefix decode mismatch status=%s\n",
                                 i, status_str(fst));
                    ok = false;
                    break;
                }
            }
            // Corrupt prefix on a throwaway decode attempt to ensure reused DCtx recovers cleanly
            if (i == 2) {
                std::vector<uint8_t> bad_pref(64, 0x5Au);
                std::vector<uint8_t> junk;
                (void)decomp_ring.decompress_with_prefix(comp.data(), comp.size(),
                                                         bad_pref.data(), bad_pref.size(), junk);
            }
            Status dst = decomp_ring.decompress_with_prefix(comp.data(), comp.size(),
                                                            prev_prefix.data(), prev_prefix.size(),
                                                            decomp);
            if (dst != Status::Ok || decomp != raw) {
                std::fprintf(stderr, "CANARY2 FAIL: rec %u mismatch status=%s\n", i, status_str(dst));
                ok = false;
                break;
            }
            prev_prefix = raw;
        }
        if (ok) {
            ++passed;
            std::printf("CANARY2 PASS: DictRing sliding prefix + reset recovery\n");
        }
    }

    // Canary 3 (Z3): Chunked streaming encoder terminates with ZSTD_e_end + checksum + 0-byte support
    {
        std::string payload = "streaming-end-marker:";
        payload.append(512, 'Z');
        std::vector<uint8_t> frame, empty_frame, out;
        Status s1 = StreamTransport::compress_chunked_frame(
            reinterpret_cast<const uint8_t*>(payload.data()), payload.size(),
            31, true, true, 3, 14, frame);
        Status s2 = StreamTransport::compress_chunked_frame(
            nullptr, 0, 31, true, true, 3, 14, empty_frame);
        FrameHeaderInfo hi;
        Status s3 = (s1 == Status::Ok)
                        ? FrameCodec::inspect_frame_header(frame.data(), frame.size(), hi)
                        : s1;
        Status s4 = (s1 == Status::Ok)
                        ? FrameCodec::decompress_concat_stream(frame.data(), frame.size(), out, 19, 23)
                        : s1;
        std::vector<uint8_t> empty_out;
        Status s5 = (s2 == Status::Ok)
                        ? FrameCodec::decompress_concat_stream(empty_frame.data(), empty_frame.size(), empty_out, 7, 7)
                        : s2;
        if (s1 == Status::Ok && s2 == Status::Ok && s3 == Status::Ok && s4 == Status::Ok &&
            s5 == Status::Ok && hi.has_checksum && hi.frame_size == frame.size() &&
            out.size() == payload.size() &&
            std::memcmp(out.data(), payload.data(), payload.size()) == 0 &&
            empty_out.empty()) {
            ++passed;
            std::printf("CANARY3 PASS: chunked ZSTD_e_end termination + 0-byte frame\n");
        } else {
            std::fprintf(stderr, "CANARY3 FAIL: s1=%s s2=%s s3=%s s4=%s s5=%s fsz=%zu len=%zu\n",
                         status_str(s1), status_str(s2), status_str(s3), status_str(s4), status_str(s5),
                         hi.frame_size, frame.size());
        }
    }

    std::printf("canary: %d/%d passed\n", passed, total);
    return passed == total ? 0 : 1;
}
