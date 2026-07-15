// Minimal test: decompress pk.bin using real pvac::compress::unpack
#define __AES__
#define __SSE2__
#include <cstdio>
#include <cstdint>
#include <vector>
#include <fstream>
#include "pvac/core/pvac_compress.hpp"
#include "pvac_artifact_serialize.hpp"

int main() {
    // Read pk.bin
    std::ifstream f("hfhe-challenge/pk.bin", std::ios::binary | std::ios::ate);
    if (!f) { std::fprintf(stderr, "cannot open pk.bin\n"); return 1; }
    size_t sz = (size_t)f.tellg();
    std::vector<uint8_t> compressed(sz);
    f.seekg(0);
    f.read((char*)compressed.data(), sz);
    f.close();

    // Decompress using real library
    auto raw = pvac::compress::unpack(compressed);
    std::fprintf(stderr, "decompressed size: %zu\n", raw.size());
    
    // Parse pubkey
    auto pk = pvac_ser::deserialize_pubkey_raw(raw.data(), raw.size());
    std::fprintf(stderr, "canon_tag: 0x%016llx\n", (unsigned long long)pk.canon_tag);
    std::fprintf(stderr, "H_digest: ");
    for (int i = 0; i < 32; i++) std::fprintf(stderr, "%02x", pk.H_digest[i]);
    std::fprintf(stderr, "\n");
    
    // Write raw decompressed to stdout
    fwrite(raw.data(), 1, raw.size(), stdout);
    return 0;
}
