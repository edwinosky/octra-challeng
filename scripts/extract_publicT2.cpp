// extract_publicT2.cpp - Extrae public_T sin dependencia full pvac
// Usa la misma estructura que verify_lpn_sample_binding.cpp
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
#include <stdexcept>
#include <numeric>
#define NOMINMAX

#include "pvac/core/types.hpp"
#include "pvac/core/ct_safe.hpp"
#include "pvac/core/hash.hpp"

// Simplificaciones para no linkear el pvac completo
// Necesitamos: fp_add, fp_sub, fp_mul, fp_inv, fp_from_u64
// y las funciones de public_layer_aggregate
// Ademas la deserializacion del bundle y cipher

// Usamos los serializadores de verify_lpn_sample_binding
#include "../hfhe-challenge/source/pvac_artifact_serialize.hpp"

using namespace pvac;

static std::vector<uint8_t> read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) { std::fprintf(stderr, "cannot open %s\n", path.c_str()); return {}; }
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

static std::string fp_hex(const Fp& x) {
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
        // Cargar PK descomprimida
        auto compressed = read_file(pk_path);
        if (compressed.empty()) return 1;
        
        auto raw = pvac::compress::unpack(compressed.data(), compressed.size());
        std::fprintf(stderr, "PK decompressed: %zu bytes\n", raw.size());
        
        PubKey pk = pvac_ser::deserialize_pubkey(raw.data(), raw.size());
        std::fprintf(stderr, "PK parsed: B=%d m_bits=%d n_bits=%d lpn_n=%d lpn_t=%d canon_tag=0x%016llx\n",
                     pk.prm.B, pk.prm.m_bits, pk.prm.n_bits, pk.prm.lpn_n, pk.prm.lpn_t,
                     (unsigned long long)pk.canon_tag);

        // Cargar bundle
        auto in = read_file(ct_path);
        if (in.empty()) return 1;
        
        if (in.size() < BUNDLE_MAGIC.size() ||
            !std::equal(BUNDLE_MAGIC.begin(), BUNDLE_MAGIC.end(), in.begin())) {
            throw std::runtime_error("bad bundle magic");
        }

        size_t pos = BUNDLE_MAGIC.size();
        uint64_t count = take_u64(in, pos);
        std::fprintf(stderr, "Bundle: %llu ciphers\n", (unsigned long long)count);

        std::vector<Cipher> cts;
        for (uint64_t i = 0; i < count; ++i) {
            uint64_t n = take_u64(in, pos);
            Cipher C = pvac_ser::deserialize_cipher(in.data() + pos, static_cast<size_t>(n));
            cts.push_back(C);
            pos += static_cast<size_t>(n);
        }

        if (pos != in.size()) {
            std::fprintf(stderr, "WARNING: %zu trailing bytes\n", in.size() - pos);
        }

        // Extraer public_T por layer
        printf("{\"cipher_count\":%zu,\"ciphers\":[\n", cts.size());
        for (size_t ci = 0; ci < cts.size(); ++ci) {
            const auto& C = cts[ci];
            printf("  {\"idx\":%zu,\"layers\":%zu,\"edges\":%zu,\"slots\":%zu,\n",
                   ci, C.L.size(), C.E.size(), C.slots);
            printf("   \"layers\":[\n");
            
            for (size_t lid = 0; lid < C.L.size(); ++lid) {
                const Layer& L = C.L[lid];
                printf("     {\"id\":%zu,\"rule\":\"%s\",\"seed_ztag\":\"0x%016llx\",\"nonce_lo\":\"0x%016llx\",\"nonce_hi\":\"0x%016llx\",",
                       lid,
                       L.rule == RRule::BASE ? "BASE" : (L.rule == RRule::PROD ? "PROD" : "UNK"),
                       (unsigned long long)L.seed.ztag,
                       (unsigned long long)L.seed.nonce.lo,
                       (unsigned long long)L.seed.nonce.hi);
                if (L.rule == RRule::PROD)
                    printf("\"pa\":%u,\"pb\":%u,",L.pa,L.pb);
                printf("\"public_T\":[\n");
                
                for (size_t slot = 0; slot < C.slots; ++slot) {
                    Fp t = public_layer_aggregate(pk, C, (uint32_t)lid, slot);
                    printf("       \"%s\"%s", fp_hex(t).c_str(), slot+1<C.slots?",":"");
                }
                printf("]\n     }%s\n", lid+1<C.L.size()?",":"");
            }
            printf("   ]\n  }%s\n", ci+1<cts.size()?",":"");
        }
        printf("]}\n");

        // Wrapped analysis
        printf("\n=== WRAPPED ANALYSIS ===\n");
        for (size_t ci = 1; ci < cts.size(); ++ci) {
            const auto& C = cts[ci];
            if (C.L.size() >= 2) {
                Fp T0 = public_layer_aggregate(pk, C, 0, 0);
                Fp T1 = public_layer_aggregate(pk, C, 1, 0);
                Fp sum = fp_add(T0, T1);
                Fp diff = fp_sub(T0, T1);
                printf("ct%02zu T0=%s\n      T1=%s\n      T0+T1=%s\n      T0-T1=%s\n",
                       ci, fp_hex(T0).c_str(), fp_hex(T1).c_str(),
                       fp_hex(sum).c_str(), fp_hex(diff).c_str());
                
                // extra layers
                for (size_t lid = 2; lid < C.L.size(); ++lid) {
                    Fp T = public_layer_aggregate(pk, C, (uint32_t)lid, 0);
                    printf("      T%zu=%s\n", lid, fp_hex(T).c_str());
                }
            }
        }

    } catch (const std::exception& e) {
        std::fprintf(stderr, "Error: %s\n", e.what());
        return 1;
    }

    return 0;
}
