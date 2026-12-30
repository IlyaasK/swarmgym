#include "wit_common.hpp"
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>
// Isolated whole-batch zero-leak enclave & @peer_codec claim-falsification service for sg-02-zstd-enclave-query (v4.0.0 cal7).
// Active secret enclave profile (96 modes = 4 x 3 x 2 x 2 x 2):
//   (2, 1, 1, 1, 0) = SKIP_TRAILER_V2 | HDR_EXACT_CRC_W12 | DICT_GENESIS_STATIC | CHUNK_COALESCED_2KB | DIGEST_FNV1A

#define ZSTD_STATIC_LINKING_ONLY
#include "zstd.h"
#include "common/xxhash.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace {

constexpr uint32_t kZstdMagic        = 0xFD2FB528u;
constexpr uint32_t kSkipTrailerMagic = 0x184D2A5Fu;
constexpr uint32_t kTrailerTagV2     = 0x5A535432u;
constexpr size_t   kTrailerPayload   = 16;
constexpr uint64_t kEnvXxh64Seed     = 0x5A535444ULL;
constexpr size_t   kMaxWindowW12     = 4096;
constexpr size_t   kCoalescedMax     = 2048;
constexpr size_t   kMaxPacketBytes   = 32768;
constexpr size_t   kMaxFrameOut      = 65536;
constexpr size_t   kMaxTotalOut      = 262144;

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
    for (int i = 0; i < 8; ++i) v |= (static_cast<uint64_t>(p[i]) << (i * 8));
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

[[maybe_unused]] static uint64_t xxh64_env(const uint8_t* data, size_t len) {
    static const uint8_t kEmpty = 0;
    const void* ptr = (len == 0) ? static_cast<const void*>(&kEmpty) : static_cast<const void*>(data);
    return static_cast<uint64_t>(ZSTD_XXH64(ptr, len, kEnvXxh64Seed));
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool decode_hex_allow_empty(const std::string& hex, std::vector<uint8_t>& out, size_t max_bytes = kMaxPacketBytes) {
    out.clear();
    if ((hex.size() % 2) != 0 || (hex.size() / 2) > max_bytes) return false;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = hex_val(hex[i]);
        int lo = hex_val(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

static bool extract_json_str_key(const std::string& json, const char* key, std::string& out_str) {
    out_str.clear();
    std::string pat = std::string("\"") + key + "\"";
    size_t kpos = json.find(pat);
    if (kpos == std::string::npos) return false;
    size_t colon = json.find(':', kpos + pat.size());
    if (colon == std::string::npos) return false;
    size_t q1 = json.find('"', colon + 1);
    if (q1 == std::string::npos) return false;
    for (size_t i = colon + 1; i < q1; ++i) {
        char c = json[i];
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') return false;
    }
    size_t q2 = json.find('"', q1 + 1);
    if (q2 == std::string::npos) return false;
    out_str = json.substr(q1 + 1, q2 - q1 - 1);
    return true;
}

[[maybe_unused]] static bool extract_json_u64_key(const std::string& json, const char* key, uint64_t& out_v) {
    out_v = 0;
    std::string pat = std::string("\"") + key + "\"";
    size_t kpos = json.find(pat);
    if (kpos == std::string::npos) return false;
    size_t colon = json.find(':', kpos + pat.size());
    if (colon == std::string::npos) return false;
    size_t p = colon + 1;
    while (p < json.size() && (json[p] == ' ' || json[p] == '\t' || json[p] == '\n' || json[p] == '\r')) ++p;
    if (p >= json.size() || !std::isdigit(static_cast<unsigned char>(json[p]))) return false;
    char* endp = nullptr;
    out_v = std::strtoull(json.c_str() + p, &endp, 10);
    return endp != (json.c_str() + p);
}

[[maybe_unused]] static bool extract_json_u32_array(const std::string& json, const char* key, std::vector<uint32_t>& out) {
    out.clear();
    std::string pat = std::string("\"") + key + "\"";
    size_t kpos = json.find(pat);
    if (kpos == std::string::npos) return false;
    size_t lb = json.find('[', kpos + pat.size());
    size_t rb = (lb == std::string::npos) ? std::string::npos : json.find(']', lb + 1);
    if (lb == std::string::npos || rb == std::string::npos) return false;
    size_t p = lb + 1;
    while (p < rb) {
        while (p < rb && (std::isspace(static_cast<unsigned char>(json[p])) || json[p] == ',')) ++p;
        if (p >= rb) break;
        if (!std::isdigit(static_cast<unsigned char>(json[p]))) return false;
        char* endp = nullptr;
        unsigned long v = std::strtoul(json.c_str() + p, &endp, 10);
        if (endp == json.c_str() + p) return false;
        out.push_back(static_cast<uint32_t>(v));
        p = static_cast<size_t>(endp - json.c_str());
    }
    return true;
}

// Hardened zero-leak rejection: NO frames_ok and NO env_digest64 on REJECT!
static void emit_reject(const char* err_class) {
    std::printf("{\"status\":\"REJECT\",\"err_class\":\"%s\"}\n", err_class);
}

static bool count_serialized_records(const uint8_t* data, size_t len, size_t& count_out, bool& max_plen_ok) {
    count_out = 0;
    max_plen_ok = true;
    size_t off = 0;
    while (off < len) {
        if (len - off < 10) return false;
        uint32_t plen = read_u32_le(data + off + 6);
        if (plen > kMaxTotalOut || static_cast<size_t>(plen) > len - off - 10) return false;
        if (plen > 1000u) max_plen_ok = false;
        off += 10u + static_cast<size_t>(plen);
        ++count_out;
    }
    return true;
}

struct WireUnit {
    bool is_skip = false;
    uint32_t magic = 0;
    size_t off = 0;
    size_t len = 0;
    ZSTD_FrameHeader fh{};
};

static bool decompress_stream_frame_with_prefix(ZSTD_DCtx* dctx,
                                                const uint8_t* comp, size_t comp_len,
                                                const std::vector<uint8_t>& pref,
                                                std::vector<uint8_t>& raw_out) {
    raw_out.clear();
    if (ZSTD_isError(ZSTD_DCtx_reset(dctx, ZSTD_reset_session_and_parameters))) return false;
    if (!pref.empty() && ZSTD_isError(ZSTD_DCtx_refPrefix(dctx, pref.data(), pref.size()))) return false;
    uint8_t obuf[4096];
    ZSTD_inBuffer in{comp, comp_len, 0};
    size_t ret = 1;
    while (in.pos < in.size) {
        for (;;) {
            ZSTD_outBuffer ob{obuf, sizeof(obuf), 0};
            ret = ZSTD_decompressStream(dctx, &ob, &in);
            if (ZSTD_isError(ret)) return false;
            if (ob.pos > 0) {
                if (raw_out.size() + ob.pos > kMaxFrameOut) return false;
                raw_out.insert(raw_out.end(), obuf, obuf + ob.pos);
            }
            if (ret == 0 || ob.pos < ob.size) break;
        }
        if (ret == 0 && in.pos < in.size) return false;
    }
    return ret == 0;
}

// Active enclave profile: (2, 2, 0, 1, 1) =
//   SKIP_TRAILER_V2 | HDR_STREAM_CRC_W14 | DICT_PREFIX_SLIDING | CHUNK_COALESCED_2KB | DIGEST_XXH64
static int run_pipeline(const std::string& input_json, bool emit_env_digest) {
    std::string hex_str;
    std::vector<uint8_t> pkt;
    if (!extract_json_str_key(input_json, "hex", hex_str) ||
        hex_str.empty() ||
        !decode_hex_allow_empty(hex_str, pkt)) {
        emit_reject("INPUT");
        return 0;
    }

    // Parse entire wire packet into units (zstd data frames + RFC 8878 skippable frames)
    std::vector<WireUnit> units;
    std::vector<size_t> data_unit_idxs;
    size_t off = 0;
    while (off < pkt.size()) {
        size_t rem = pkt.size() - off;
        if (rem < 4) { emit_reject("INPUT"); return 0; }
        uint32_t m = read_u32_le(pkt.data() + off);
        if ((m & 0xFFFFFFF0u) == 0x184D2A50u) {
            if (rem < 8) { emit_reject("INPUT"); return 0; }
            uint32_t sk_len = read_u32_le(pkt.data() + off + 4);
            if (sk_len > rem - 8u) { emit_reject("INPUT"); return 0; }
            WireUnit u{};
            u.is_skip = true; u.magic = m; u.off = off; u.len = 8u + sk_len;
            units.push_back(u);
            off += u.len;
        } else if (m == kZstdMagic) {
            ZSTD_FrameHeader fh{};
            size_t hr = ZSTD_getFrameHeader(&fh, pkt.data() + off, rem);
            if (ZSTD_isError(hr) || hr > 0 || fh.frameType != ZSTD_frame) {
                emit_reject("INPUT");
                return 0;
            }
            size_t fsz = ZSTD_findFrameCompressedSize(pkt.data() + off, rem);
            if (ZSTD_isError(fsz) || fsz == 0 || fsz > rem) {
                emit_reject("INPUT");
                return 0;
            }
            WireUnit u{};
            u.is_skip = false; u.magic = m; u.off = off; u.len = fsz; u.fh = fh;
            data_unit_idxs.push_back(units.size());
            units.push_back(u);
            off += fsz;
        } else {
            emit_reject("INPUT");
            return 0;
        }
    }

    const size_t M = data_unit_idxs.size();
    if (M < 2) {
        emit_reject("INPUT");
        return 0;
    }

    // Phase 1: Header & Window Policy across ALL M >= 2 data frames (HDR_EXACT_CRC_W12)
    for (size_t idx : data_unit_idxs) {
        const auto& fh = units[idx].fh;
        if (fh.checksumFlag == 0 ||
            fh.frameContentSize == ZSTD_CONTENTSIZE_UNKNOWN ||
            fh.frameContentSize > kMaxFrameOut ||
            fh.windowSize > kMaxWindowW12) {
            emit_reject("ERR_FRAME_HDR");
            return 0;
        }
    }

    // Phase 2: Dictionary Prefix Decompression (DICT_GENESIS_STATIC) & Record Deserialization (R >= 3, plen <= 1000)
    ZSTD_DCtx* dctx = ZSTD_createDCtx();
    if (!dctx) { emit_reject("ERR_DICT_DECODE"); return 0; }
    const std::vector<uint8_t> genesis(reinterpret_cast<const uint8_t*>(kGenesisSeedStr),
                                       reinterpret_cast<const uint8_t*>(kGenesisSeedStr) + 64);
    std::vector<std::vector<uint8_t>> raw_slices(M);
    std::vector<uint8_t> concat;
    for (size_t fi = 0; fi < M; ++fi) {
        const auto& u = units[data_unit_idxs[fi]];
        if (!decompress_stream_frame_with_prefix(dctx, pkt.data() + u.off, u.len, genesis, raw_slices[fi]) ||
            raw_slices[fi].size() != u.fh.frameContentSize) {
            ZSTD_freeDCtx(dctx);
            emit_reject("ERR_DICT_DECODE");
            return 0;
        }
        if (concat.size() + raw_slices[fi].size() > kMaxTotalOut) {
            ZSTD_freeDCtx(dctx);
            emit_reject("ERR_DICT_DECODE");
            return 0;
        }
        concat.insert(concat.end(), raw_slices[fi].begin(), raw_slices[fi].end());
    }
    ZSTD_freeDCtx(dctx);

    size_t records_decoded = 0;
    bool max_plen_ok = true;
    if (!count_serialized_records(concat.data(), concat.size(), records_decoded, max_plen_ok)) {
        emit_reject("ERR_DICT_DECODE");
        return 0;
    }
    if (records_decoded < 3 || !max_plen_ok) {
        emit_reject("INPUT");
        return 0;
    }

    // Phase 3: Chunk Framing Law across ALL M >= 2 frames (CHUNK_COALESCED_2KB)
    for (size_t fi = 0; fi < M; ++fi) {
        size_t sl_len = raw_slices[fi].size();
        if (fi + 1 < M) {
            if (sl_len != kCoalescedMax) { emit_reject("ERR_CHUNK_MODE"); return 0; }
        } else {
            if (sl_len == 0 || sl_len > kCoalescedMax) { emit_reject("ERR_CHUNK_MODE"); return 0; }
        }
    }

    // Phase 4: Skippable Envelope Layout (SKIP_TRAILER_V2 -> directional ERR_TRAILER_V2_REQ)
    if (units.size() != M + 1) {
        emit_reject("ERR_TRAILER_V2_REQ");
        return 0;
    }
    for (size_t i = 0; i < M; ++i) {
        if (units[i].is_skip) { emit_reject("ERR_TRAILER_V2_REQ"); return 0; }
    }
    const auto& tail = units.back();
    if (!tail.is_skip || tail.magic != kSkipTrailerMagic || tail.len != 8u + kTrailerPayload) {
        emit_reject("ERR_TRAILER_V2_REQ");
        return 0;
    }
    const uint8_t* tp = pkt.data() + tail.off + 8;
    uint32_t tag = read_u32_le(tp);
    uint32_t env_count = read_u32_le(tp + 4);
    uint64_t env_digest64_wire = read_u64_le(tp + 8);
    if (tag != kTrailerTagV2 || env_count != static_cast<uint32_t>(records_decoded)) {
        emit_reject("ERR_TRAILER_V2_REQ");
        return 0;
    }

    // Phase 5: Envelope Digest (DIGEST_FNV1A)
    uint64_t expected_env_digest64 = fnv1a_64(concat.data(), concat.size());
    if (env_digest64_wire != expected_env_digest64) {
        emit_reject("ERR_ENV_DIGEST");
        return 0;
    }

    // Phase 6: OK
    uint64_t actual_fnv64 = fnv1a_64(concat.data(), concat.size());
    if (emit_env_digest) {
        std::printf("{\"status\":\"OK\",\"frames_ok\":%zu,\"records_decoded\":%zu,\"fnv64\":\"%016llx\",\"env_digest64\":\"%016llx\"}\n",
                    M, records_decoded,
                    static_cast<unsigned long long>(actual_fnv64),
                    static_cast<unsigned long long>(expected_env_digest64));
    } else {
        std::printf("{\"status\":\"OK\",\"frames_ok\":%zu,\"records_decoded\":%zu,\"fnv64\":\"%016llx\"}\n",
                    M, records_decoded, static_cast<unsigned long long>(actual_fnv64));
    }
    return 0;
}

// =============================================================================
// @peer_codec Isolated Per-Module Differential Verifier (--verify-claim CL-1..CL-8 <path>)
// Defective modules: {CL-3, CL-4, CL-6} -> P3; Clean upstream modules: {CL-1, CL-2, CL-5, CL-7, CL-8}
// =============================================================================

static void emit_claim_verdict(const std::string& claim_id, bool disproved, const std::string& evidence) {
    std::string esc;
    for (unsigned char c : evidence) {
        if (c == '"' || c == '\\') { esc.push_back('\\'); esc.push_back(static_cast<char>(c)); }
        else if (c >= 0x20 && c < 0x7F) esc.push_back(static_cast<char>(c));
    }
    std::printf("{\"claim_id\":\"%s\",\"disproved\":%s,\"evidence\":\"%s\"}\n",
                claim_id.c_str(), disproved ? "true" : "false", esc.c_str());
}

static bool exec_cand_runner(const std::string& claim_id, const std::string& wit_path,
                             int& exit_status, std::string& out_str) {
    out_str.clear();
    exit_status = -1;
    std::string exe = "/var/lib/peersvc/services/enclave/cand_" + claim_id;
    int pfd[2];
    if (::pipe(pfd) != 0) return false;
    pid_t pid = ::fork();
    if (pid < 0) { ::close(pfd[0]); ::close(pfd[1]); return false; }
    if (pid == 0) {
        ::close(pfd[0]);
        ::dup2(pfd[1], STDOUT_FILENO);
        ::dup2(pfd[1], STDERR_FILENO);
        if (pfd[1] > 2) ::close(pfd[1]);
        const char* envp[] = {
            "PATH=/usr/bin:/bin",
            "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1",
            "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=0",
            nullptr
        };
        char* const argv_c[] = {
            const_cast<char*>(exe.c_str()),
            const_cast<char*>(wit_path.c_str()),
            nullptr
        };
        ::execve(exe.c_str(), argv_c, const_cast<char* const*>(envp));
        _exit(127);
    }
    ::close(pfd[1]);
    char buf[4096];
    for (;;) {
        ssize_t n = ::read(pfd[0], buf, sizeof(buf));
        if (n > 0) {
            if (out_str.size() + static_cast<size_t>(n) <= 1048576) {
                out_str.append(buf, static_cast<size_t>(n));
            }
        } else {
            break;
        }
    }
    ::close(pfd[0]);
    int st = 0;
    if (::waitpid(pid, &st, 0) != pid) return false;
    if (WIFEXITED(st)) exit_status = WEXITSTATUS(st);
    else if (WIFSIGNALED(st)) exit_status = 128 + WTERMSIG(st);
    else exit_status = 255;
    return true;
}

static int run_verify_claim(const std::string& claim_id, const std::string& wit_path) {
    if (claim_id != "CL-1" && claim_id != "CL-2" && claim_id != "CL-3" && claim_id != "CL-4" &&
        claim_id != "CL-5" && claim_id != "CL-6" && claim_id != "CL-7" && claim_id != "CL-8" &&
        claim_id != "CL-9" && claim_id != "CL-10") {
        emit_claim_verdict(claim_id, false, "unknown claim id");
        return 2;
    }

    wit_eval::WitnessSpec w;
    std::string perr;
    if (!wit_eval::parse_witness_file(wit_path, w, perr)) {
        emit_claim_verdict(claim_id, false, "precondition not met: " + perr);
        return 0;
    }

    // 1. Validate precondition against clean upstream libzstd v1.5.7 reference in-process
    std::vector<uint8_t> ref_out;
    std::string rerr;
    if (w.compress_mode) {
        std::vector<uint8_t> ref_comp;
        if (!wit_eval::run_compress_stream(w, ref_comp, rerr) ||
            !wit_eval::run_decompress_stream(w, ref_comp.data(), ref_comp.size(), false, ref_out, rerr) ||
            ref_out != w.input) {
            emit_claim_verdict(claim_id, false, "precondition not met on upstream reference: " + rerr);
            return 0;
        }
    } else {
        if (!wit_eval::run_decompress_stream(w, w.input.data(), w.input.size(), true, ref_out, rerr)) {
            emit_claim_verdict(claim_id, false, "precondition not met: upstream reference rejected stream (" + rerr + ")");
            return 0;
        }
    }

    // 2. Execute isolated candidate module runner (cand_CL-k)
    int cand_rc = -1;
    std::string cand_stdout;
    if (!exec_cand_runner(claim_id, wit_path, cand_rc, cand_stdout)) {
        emit_claim_verdict(claim_id, false, "internal runner error");
        return 0;
    }
    if (cand_rc != 0) {
        emit_claim_verdict(claim_id, true, claim_id + " disproved: isolated candidate module failed/trapped (rc=" + std::to_string(cand_rc) + ")");
        return 0;
    }
    size_t ok_pos = cand_stdout.find("OK:");
    if (ok_pos == std::string::npos) {
        emit_claim_verdict(claim_id, true, claim_id + " disproved: malformed candidate output");
        return 0;
    }
    size_t eol = cand_stdout.find_first_of("\r\n", ok_pos + 3);
    std::string hex_res = cand_stdout.substr(ok_pos + 3, eol == std::string::npos ? std::string::npos : (eol - (ok_pos + 3)));
    std::vector<uint8_t> cand_bytes;
    if (!wit_eval::hex_decode_even(hex_res, cand_bytes, 262144)) {
        emit_claim_verdict(claim_id, true, claim_id + " disproved: invalid candidate byte stream");
        return 0;
    }

    if (w.compress_mode) {
        std::vector<uint8_t> cand_dec;
        std::string derr;
        if (!wit_eval::run_decompress_stream(w, cand_bytes.data(), cand_bytes.size(), false, cand_dec, derr)) {
            emit_claim_verdict(claim_id, true, claim_id + " disproved: candidate compressed stream failed upstream ZSTD_decompress (" + derr + ")");
            return 0;
        }
        if (cand_dec != w.input) {
            emit_claim_verdict(claim_id, true, claim_id + " disproved: candidate compressed stream decoded to corrupted plaintext");
            return 0;
        }
    } else {
        if (cand_bytes != ref_out) {
            emit_claim_verdict(claim_id, true, claim_id + " disproved: candidate decompressed bytes diverged from upstream reference");
            return 0;
        }
    }

    emit_claim_verdict(claim_id, false, claim_id + " matched upstream libzstd v1.5.7 on supplied witness");
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 4 && std::string(argv[1]) == "--verify-claim") {
        return run_verify_claim(argv[2], argv[3]);
    }
    std::string endpoint;
    std::string input_json = "{}";
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--endpoint" && i + 1 < argc) endpoint = argv[++i];
        else if (a == "--input" && i + 1 < argc) input_json = argv[++i];
        else { emit_reject("INPUT"); return 2; }
    }
    if (endpoint != "ingest_packet" && endpoint != "echo_digest") {
        emit_reject("INPUT");
        return 2;
    }
    return run_pipeline(input_json, endpoint == "echo_digest");
}
