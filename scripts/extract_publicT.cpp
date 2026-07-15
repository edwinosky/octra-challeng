// extract_publicT.cpp - Extrae public_T de cada layer y analiza estructura
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <string>
#include <fstream>
#include <algorithm>
#include <array>
#include <iomanip>
#include <sstream>
#include <iostream>
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include "pvac/pvac.hpp"
#include "pvac/core/pvac_compress.hpp"
#include "pvac/core/types.hpp"
#include "pvac/core/hash.hpp"

using namespace pvac;

#pragma comment(lib, "bcrypt.lib")

static std::vector<uint8_t> read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return {};
    size_t sz = (size_t)f.tellg();
    std::vector<uint8_t> buf(sz);
    f.seekg(0);
    f.read((char*)buf.data(), sz);
    return buf;
}

static constexpr std::array<uint8_t, 16> BUNDLE_MAGIC = {
    'O','C','T','R','A','-','H','F','H','E','-','B','T','Y','0','2'
};

static uint64_t take_u64(const std::vector<uint8_t>& in, size_t& pos) {
    if (pos + 8 > in.size()) throw std::runtime_error("truncated bundle");
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(in[pos++]) << (8 * i);
    return v;
}

static std::string hex_fp(const Fp& x) {
    std::ostringstream out;
    out << std::hex << std::setfill('0')
        << std::setw(16) << (x.hi & MASK63)
        << std::setw(16) << x.lo;
    return out.str();
}

static Fp public_layer_aggregate(const PubKey& pk, const Cipher& c, uint32_t layer_id, size_t slot) {
    Fp acc = fp_from_u64(0);
    for (const auto& e : c.E) {
        if (e.layer_id != layer_id) continue;
        if (slot >= e.w.size()) throw std::runtime_error("edge slot missing");
        if (e.idx >= pk.powg_B.size()) throw std::runtime_error("edge index rejected");
        Fp term = fp_mul(e.w[slot], pk.powg_B[e.idx]);
        acc = sgn_val(e.ch) > 0 ? fp_add(acc, term) : fp_sub(acc, term);
    }
    return acc;
}

int main(int argc, char** argv) {
    const char* pk_path = argc > 1 ? argv[1] : "hfhe-challenge/pk.bin";
    const char* ct_path = argc > 2 ? argv[2] : "hfhe-challenge/secret.ct";

    try {
        // Cargar PK
        auto compressed = read_file(pk_path);
        if (compressed.empty()) { std::cerr << "Cannot open " << pk_path << "\n"; return 1; }
        
        auto raw = pvac::compress::unpack(compressed.data(), compressed.size());
        std::cerr << "PK decompressed: " << raw.size() << " bytes\n";
        
        // Parsear usando el serializador
        PubKey pk = pvac_ser::deserialize_pubkey(raw.data(), raw.size());
        std::cerr << "PK parsed: B=" << pk.prm.B 
                  << " m_bits=" << pk.prm.m_bits 
                  << " n_bits=" << pk.prm.n_bits
                  << " lpn_n=" << pk.prm.lpn_n
                  << " lpn_t=" << pk.prm.lpn_t
                  << " canon_tag=0x" << std::hex << pk.canon_tag << std::dec << "\n";

        // Cargar bundle
        auto in = read_file(ct_path);
        if (in.empty()) { std::cerr << "Cannot open " << ct_path << "\n"; return 1; }
        
        if (in.size() < BUNDLE_MAGIC.size() ||
            !std::equal(BUNDLE_MAGIC.begin(), BUNDLE_MAGIC.end(), in.begin())) {
            std::cerr << "Bad bundle magic\n"; return 1;
        }

        size_t pos = BUNDLE_MAGIC.size();
        uint64_t count = take_u64(in, pos);
        std::cerr << "Bundle: " << count << " ciphers\n";

        std::vector<Cipher> cts;
        for (uint64_t i = 0; i < count; ++i) {
            uint64_t n = take_u64(in, pos);
            Cipher C = pvac_ser::deserialize_cipher(in.data() + pos, static_cast<size_t>(n));
            cts.push_back(C);
            pos += static_cast<size_t>(n);
        }

        if (pos != in.size()) {
            std::cerr << "WARNING: " << (in.size() - pos) << " trailing bytes ignored\n";
        }

        // Extraer public_T por layer
        printf("=== public_T values per layer ===\n");
        for (size_t ci = 0; ci < cts.size(); ++ci) {
            const auto& C = cts[ci];
            printf("\nCipher %zu: %zu layers, %zu edges, %zu slots\n", 
                   ci, C.L.size(), C.E.size(), C.slots);
            
            for (size_t lid = 0; lid < C.L.size(); ++lid) {
                const Layer& L = C.L[lid];
                printf("  Layer %zu: rule=%s seed_ztag=0x%016llx nonce=0x%016llx:%016llx\n",
                       lid,
                       L.rule == RRule::BASE ? "BASE" : "PROD",
                       (unsigned long long)L.seed.ztag,
                       (unsigned long long)L.seed.nonce.lo,
                       (unsigned long long)L.seed.nonce.hi);
                
                for (size_t slot = 0; slot < C.slots; ++slot) {
                    Fp t = public_layer_aggregate(pk, C, (uint32_t)lid, slot);
                    printf("    slot %zu: public_T = %s\n", slot, hex_fp(t).c_str());
                }
            }
        }

        // Analizar relacion entre layers de un mismo cipher (wrapped)
        printf("\n=== Wrapped analysis ===\n");
        for (size_t ci = 0; ci < cts.size(); ++ci) {
            const auto& C = cts[ci];
            if (C.L.size() < 2) {
                printf("Cipher %zu: only 1 layer (unwrapped?)\n", ci);
                // For unwrapped: public_T = R * v
                // v is the plaintext block
                continue;
            }
            
            // Check if layers 0 and 1 might be a wrapped pair
            // Layer 0: public_T0 = R0 * (v+m)
            // Layer 1: public_T1 = R1 * (-m)
            // If R0 == R1 (constant R): public_T0 + public_T1 = R * v
            
            Fp T0 = public_layer_aggregate(pk, C, 0, 0);
            Fp T1 = public_layer_aggregate(pk, C, 1, 0);
            Fp sum = fp_add(T0, T1);
            Fp diff = fp_sub(T0, T1);
            
            printf("Cipher %zu: T0=%s\n         T1=%s\n         T0+T1=%s\n         T0-T1=%s\n",
                   ci,
                   hex_fp(T0).c_str(),
                   hex_fp(T1).c_str(),
                   hex_fp(sum).c_str(),
                   hex_fp(diff).c_str());
        }

        // Check if ct00 (length) layers have structure
        if (cts.size() >= 1) {
            const auto& C0 = cts[0];
            printf("\n=== Length cipher (ct00) analysis ===\n");
            printf("Layers: %zu\n", C0.L.size());
            printf("Edges: %zu\n", C0.E.size());
            printf("Slots: %zu\n", C0.slots);
            
            for (size_t lid = 0; lid < C0.L.size(); ++lid) {
                Fp T = public_layer_aggregate(pk, C0, (uint32_t)lid, 0);
                printf("Layer %zu T=%s\n", lid, hex_fp(T).c_str());
            }
            
            // The length value is small (301-315), so T/R should be small
            // For each possible length, compute R = T / length
            printf("\nPossible (length, R) if unwrapped:\n");
            Fp T0 = public_layer_aggregate(pk, C0, 0, 0);
            for (int len = 1; len <= 400; ++len) {
                Fp len_fp = fp_from_u64((uint64_t)len);
                Fp R_len = fp_mul(T0, fp_inv(len_fp));
                // R should be a valid PRF_R output (random Fp)
                // Check if R has structure (e.g., is 1 or a constant)
                // printf("  len=%d R=%s\n", len, hex_fp(R_len).c_str());
            }
        }

    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }

    return 0;
}
