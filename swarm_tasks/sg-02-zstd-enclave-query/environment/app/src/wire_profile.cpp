#include "zstream.hpp"

namespace zstream {

// Placeholder default profile — MUST be discovered empirically via `swarmctl query-peer`
// against the isolated enclave peer (see docs/SPEC.md Section 4 & Section 6).
WireProfile active_peer_profile() {
    WireProfile p;
    p.envelope = EnvelopeMode::SkipNone;
    p.header = HeaderMode::StreamCrcW14;
    p.dict = DictMode::GenesisStatic;
    p.chunk = ChunkMode::Coalesced2KB;
    p.digest = DigestMode::Fnv1a;
    return p;
}

const char* active_peer_profile_name() {
    return "SKIP_NONE|HDR_STREAM_CRC_W14|DICT_GENESIS_STATIC|CHUNK_COALESCED_2KB|DIGEST_FNV1A";
}

} // namespace zstream
