#include "wit_common.hpp"
#include <unistd.h>

int main(int argc, char** argv) {
    alarm(5);
    if (argc < 2) return 2;
    wit_eval::WitnessSpec w;
    std::string err;
    if (!wit_eval::parse_witness_file(argv[1], w, err)) return 2;
    std::vector<uint8_t> out;
    if (w.compress_mode) {
        if (!wit_eval::run_compress_stream(w, out, err)) {
            std::fprintf(stderr, "ERR:%s\n", err.c_str());
            return 3;
        }
    } else {
        if (!wit_eval::run_decompress_stream(w, w.input.data(), w.input.size(), true, out, err)) {
            std::fprintf(stderr, "ERR:%s\n", err.c_str());
            return 3;
        }
    }
    std::string h = wit_eval::hex_encode_bytes(out);
    std::printf("OK:%s\n", h.c_str());
    return 0;
}
