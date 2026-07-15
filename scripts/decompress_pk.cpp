#include <cstdio>
#include <cstdint>
#include <vector>
#include <fstream>
#include "pvac/core/pvac_compress.hpp"

int main() {
    std::ifstream f("hfhe-challenge/pk.bin", std::ios::binary | std::ios::ate);
    if (!f) { std::fprintf(stderr, "cannot open pk.bin\n"); return 1; }
    size_t sz = (size_t)f.tellg();
    std::vector<uint8_t> compressed(sz);
    f.seekg(0);
    f.read((char*)compressed.data(), sz);
    f.close();

    auto raw = pvac::compress::unpack(compressed);
    std::fprintf(stderr, "decompressed size: %zu\n", raw.size());

    std::ofstream of("scripts/pk_raw.bin", std::ios::binary);
    of.write((const char*)raw.data(), raw.size());
    of.close();

    std::fprintf(stderr, "first 8 bytes: ");
    for (int i = 0; i < 8 && i < (int)raw.size(); i++)
        std::fprintf(stderr, "%02x", raw[i]);
    std::fprintf(stderr, "\n");
    return 0;
}
