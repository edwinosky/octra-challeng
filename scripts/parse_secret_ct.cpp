#include "pvac/core/pvac_compress.hpp"
#include <fstream>
#include <iostream>
#include <vector>
#include <string>
#include <cstdint>
#include <iomanip>
#include <set>
#include <map>
#include <sstream>
#include <algorithm>
#include <cstring>
#include <array>
#include <intrin.h>

// ---- Minimal pvac types needed for deserialization ----
namespace pvac {

struct Fp { uint64_t lo; uint64_t hi; };

struct BitVec {
    uint64_t nbits;
    std::vector<uint64_t> w;
    size_t popcnt() const {
        size_t c = 0;
        for (auto x : w) c += __popcnt64(x);
        return c;
    }
};

struct Params {
    int B = 337;
    int m_bits = 8192;
    int n_bits = 16384;
    int h_col_wt = 192;
    int x_col_wt = 128;
    int err_wt = 128;
    double noise_entropy_bits = 120.0;
    double tuple2_fraction = 0.55;
    double depth_slope_bits = 16.0;
    size_t edge_budget = 1200000;
    int lpn_n = 4096;
    int lpn_t = 16384;
    int lpn_tau_num = 1;
    int lpn_tau_den = 8;
    double recrypt_lo = 0.48;
    double recrypt_hi = 0.52;
    int recrypt_rounds = 8;
};

struct Nonce128 { uint64_t lo; uint64_t hi; };

struct Ubk { std::vector<int> perm; std::vector<int> inv; };

struct RSeed { uint64_t ztag; Nonce128 nonce; };

enum class RRule : uint8_t { BASE = 0, PROD = 1 };

struct Layer {
    RRule rule;
    RSeed seed;
    uint32_t pa = 0, pb = 0;
    std::array<uint8_t, 32> R_com = {};
    std::vector<std::array<uint8_t, 32>> PC;
};

enum EdgeSign : uint8_t { SGN_P = 0, SGN_M = 1 };

struct Edge {
    uint32_t layer_id;
    uint16_t idx;
    uint8_t ch;
    std::vector<Fp> w;
    BitVec s;
};

struct Cipher {
    std::vector<Layer> L;
    std::vector<Edge> E;
    std::vector<Fp> c0;
    size_t slots = 1;
};

struct PubKey {
    Params prm;
    uint64_t canon_tag = 0;
    std::vector<BitVec> H;
    Ubk ubk;
    std::array<uint8_t, 32> H_digest = {};
    Fp omega_B = {};
    std::vector<Fp> powg_B;
};

} // namespace pvac

// ---- Minimal deserializer (copied from pvac_artifact_serialize.hpp) ----
namespace pvac_ser {

static constexpr uint8_t MAGIC[4] = {'P', 'V', 'A', 'C'};
static constexpr uint8_t VERSION = 0x03;
static constexpr uint8_t TAG_CIPHER = 0;
static constexpr uint8_t TAG_PUBKEY = 1;

struct Reader {
    const uint8_t* p;
    const uint8_t* end;
    bool failed = false;
    char error[128] = {0};

    Reader(const uint8_t* data, size_t len) : p(data), end(data + len) {}

    void fail(const char* msg) {
        if (!failed) { failed = true; std::snprintf(error, sizeof(error), "%s", msg); }
    }
    void need(size_t n) { if (failed) return; if (p + n > end) fail("truncated"); }
    uint8_t u8() { need(1); if (failed) return 0; return *p++; }
    uint16_t u16() { need(2); if (failed) return 0; uint16_t v = p[0] | (uint16_t)p[1] << 8; p += 2; return v; }
    uint32_t u32() { need(4); if (failed) return 0; uint32_t v = 0; for (int i = 0; i < 4; ++i) v |= (uint32_t)p[i] << (8 * i); p += 4; return v; }
    uint64_t u64() { need(8); if (failed) return 0; uint64_t v = 0; for (int i = 0; i < 8; ++i) v |= (uint64_t)p[i] << (8 * i); p += 8; return v; }
    int32_t i32() { return (int32_t)u32(); }
    double f64() { uint64_t bits = u64(); double v; std::memcpy(&v, &bits, 8); return v; }
    void raw(uint8_t* out, size_t n) { need(n); if (failed) { std::memset(out, 0, n); return; } std::memcpy(out, p, n); p += n; }
    size_t remaining() const { return (size_t)(end - p); }

    pvac::Fp fp() {
        uint64_t lo = u64();
        uint64_t hi = u64() & ((1ULL << 63) - 1);
        return pvac::Fp{lo, hi};
    }

    pvac::BitVec bitvec() {
        pvac::BitVec bv;
        bv.nbits = u64();
        size_t nw = (size_t)u64();
        need(nw * 8);
        if (failed) return bv;
        bv.w.resize(nw);
        for (size_t i = 0; i < nw; ++i) bv.w[i] = u64();
        return bv;
    }

    uint8_t header(uint8_t expected_tag) {
        uint8_t m[4]; raw(m, 4); if (failed) return 0;
        if (std::memcmp(m, MAGIC, 4) != 0) { fail("bad magic"); return 0; }
        uint8_t ver = u8(); if (failed) return 0;
        if (ver != VERSION) { fail("bad version"); return 0; }
        uint8_t tag = u8(); if (failed) return 0;
        if (tag != expected_tag) { fail("wrong type tag"); return 0; }
        return ver;
    }
};

static pvac::Params read_params(Reader& r, uint8_t) {
    pvac::Params prm;
    prm.B = r.i32(); prm.m_bits = r.i32(); prm.n_bits = r.i32();
    prm.h_col_wt = r.i32(); prm.x_col_wt = r.i32(); prm.err_wt = r.i32();
    prm.noise_entropy_bits = r.f64(); prm.tuple2_fraction = r.f64(); prm.depth_slope_bits = r.f64();
    prm.edge_budget = r.u64();
    prm.lpn_n = r.i32(); prm.lpn_t = r.i32(); prm.lpn_tau_num = r.i32(); prm.lpn_tau_den = r.i32();
    return prm;
}

static pvac::Layer read_layer(Reader& r, uint8_t) {
    pvac::Layer L;
    L.rule = static_cast<pvac::RRule>(r.u8());
    if (L.rule == pvac::RRule::BASE) {
        L.seed.ztag = r.u64(); L.seed.nonce.lo = r.u64(); L.seed.nonce.hi = r.u64();
    } else {
        L.pa = r.u32(); L.pb = r.u32();
    }
    size_t nPC = (size_t)r.u64();
    r.need(nPC * 32);
    if (r.failed) return L;
    L.PC.resize(nPC);
    for (size_t i = 0; i < nPC; ++i) r.raw(L.PC[i].data(), 32);
    return L;
}

static pvac::Edge read_edge(Reader& r) {
    pvac::Edge e;
    e.layer_id = r.u32(); e.idx = r.u16(); e.ch = r.u8();
    size_t nw = (size_t)r.u64();
    r.need(nw * 16);
    if (r.failed) return e;
    e.w.resize(nw);
    for (size_t i = 0; i < nw; ++i) e.w[i] = r.fp();
    e.s = r.bitvec();
    return e;
}

static pvac::Cipher deserialize_cipher(const uint8_t* data, size_t len) {
    Reader r(data, len);
    r.header(TAG_CIPHER);
    pvac::Cipher C;
    C.slots = r.u64();
    size_t nL = (size_t)r.u64(); r.need(nL * 8);
    if (!r.failed) { C.L.resize(nL); for (size_t i = 0; i < nL; ++i) C.L[i] = read_layer(r, VERSION); }
    size_t nc = (size_t)r.u64(); r.need(nc * 16);
    if (!r.failed) { C.c0.resize(nc); for (size_t i = 0; i < nc; ++i) C.c0[i] = r.fp(); }
    size_t nE = (size_t)r.u64(); r.need(nE * 8);
    if (!r.failed) { C.E.resize(nE); for (size_t i = 0; i < nE; ++i) C.E[i] = read_edge(r); }
    if (r.failed) throw std::runtime_error(r.error);
    return C;
}

static pvac::PubKey deserialize_pubkey_raw(const uint8_t* data, size_t len) {
    Reader r(data, len);
    r.header(TAG_PUBKEY);
    pvac::PubKey pk;
    pk.prm = read_params(r, VERSION);
    pk.canon_tag = r.u64();
    size_t nH = (size_t)r.u64(); r.need(nH * 8);
    if (!r.failed) { pk.H.resize(nH); for (size_t i = 0; i < nH; ++i) pk.H[i] = r.bitvec(); }
    size_t np = (size_t)r.u64(); r.need(np * 4);
    if (!r.failed) { pk.ubk.perm.resize(np); for (size_t i = 0; i < np; ++i) pk.ubk.perm[i] = r.i32(); }
    size_t ni = (size_t)r.u64(); r.need(ni * 4);
    if (!r.failed) { pk.ubk.inv.resize(ni); for (size_t i = 0; i < ni; ++i) pk.ubk.inv[i] = r.i32(); }
    r.raw(pk.H_digest.data(), 32);
    pk.omega_B = r.fp();
    size_t ng = (size_t)r.u64(); r.need(ng * 16);
    if (!r.failed) { pk.powg_B.resize(ng); for (size_t i = 0; i < ng; ++i) pk.powg_B[i] = r.fp(); }
    if (r.failed) throw std::runtime_error(r.error);
    return pk;
}

static pvac::PubKey deserialize_pubkey(const uint8_t* data, size_t len) {
    if (pvac::compress::is_packed(data, len)) {
        auto raw = pvac::compress::unpack(data, len);
        return deserialize_pubkey_raw(raw.data(), raw.size());
    }
    return deserialize_pubkey_raw(data, len);
}

} // namespace pvac_ser

// ---- Helpers ----
static std::vector<uint8_t> load_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open " + path);
    return {std::istreambuf_iterator<char>(f), {}};
}

static uint64_t read_u64(const std::vector<uint8_t>& buf, size_t& pos) {
    if (pos + 8 > buf.size()) throw std::runtime_error("truncated");
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= (uint64_t)buf[pos++] << (8 * i);
    return v;
}

static std::string hex64(uint64_t x) {
    std::ostringstream s; s << std::hex << std::setw(16) << std::setfill('0') << x; return s.str();
}

static std::string bytes_key(const uint8_t* p, size_t n) {
    return std::string((const char*)p, n);
}

static std::string bytes_key_u64(const uint64_t* p, size_t n) {
    return std::string((const char*)p, n * 8);
}

// ---- Main ----
int main(int argc, char** argv) {
    try {
        std::string root = argc > 1 ? argv[1] : ".";
        auto pb = load_file(root + "/hfhe-challenge/pk.bin");
        auto cb = load_file(root + "/hfhe-challenge/secret.ct");

        auto pk = pvac_ser::deserialize_pubkey(pb.data(), pb.size());

        const uint8_t magic[16] = {'O','C','T','R','A','-','H','F','H','E','-','B','T','Y','0','2'};
        if (cb.size() < 24 || std::memcmp(cb.data(), magic, 16) != 0)
            throw std::runtime_error("bad bundle magic");

        size_t pos = 16;
        uint64_t count = read_u64(cb, pos);
        std::vector<pvac::Cipher> cts;
        std::vector<uint64_t> lens;

        for (uint64_t i = 0; i < count; ++i) {
            uint64_t n = read_u64(cb, pos);
            if (!n || n > cb.size() - pos) throw std::runtime_error("bad member length");
            lens.push_back(n);
            cts.push_back(pvac_ser::deserialize_cipher(cb.data() + pos, n));
            pos += n;
        }
        if (pos != cb.size()) throw std::runtime_error("trailing bundle bytes");

        std::cout << "bundle.count=" << count << "\n";

        // H stats
        std::map<size_t, size_t> hw; size_t he = 0, ho = 0, hdup = 0; bool tailbad = false;
        std::set<std::string> hseen;
        for (auto& c : pk.H) {
            size_t w = c.popcnt(); hw[w]++;
            (c.popcnt() % 2 ? ho : he)++;
            if (!hseen.insert(bytes_key(reinterpret_cast<const uint8_t*>(c.w.data()), c.w.size() * 8)).second) hdup++;
            if (c.nbits % 64 && (c.w.back() >> (c.nbits % 64))) tailbad = true;
        }
        std::cout << "H.weight_hist="; for (auto [w,n] : hw) std::cout << w << ":" << n << ","; std::cout << "\n";
        std::cout << "parity_even=" << he << " parity_odd=" << ho << " duplicate_columns=" << hdup << " tail_bits_nonzero=" << tailbad << "\n";

        // Ciphertext stats
        std::set<std::string> seeds, nonces, pcs, sigmas, weights;
        size_t seeddup = 0, noncedup = 0, ztagbad = 0, pcdup = 0, sigdup = 0, wdup = 0;
        size_t totalL = 0, totalE = 0, baseL = 0, prodL = 0, emptyPC = 0, zeroW = 0, zeroS = 0, idxbad = 0, s_tailbad = 0;
        std::map<size_t, size_t> edgehist, sighist, pc_count_hist;
        std::map<uint64_t, int> nonce_lo_counts, nonce_hi_counts;
        std::set<std::string> publicsum;

        for (size_t ci = 0; ci < cts.size(); ++ci) {
            auto& c = cts[ci];
            totalL += c.L.size(); totalE += c.E.size();
            edgehist[c.E.size()]++;
            std::cout << "ct[" << ci << "].bytes=" << lens[ci]
                      << " slots=" << c.slots << " layers=" << c.L.size()
                      << " edges=" << c.E.size() << " c0=" << c.c0.size() << "\n";

            for (auto& L : c.L) {
                if (L.rule == pvac::RRule::BASE) {
                    baseL++;
                    std::string sk = hex64(L.seed.ztag) + hex64(L.seed.nonce.lo) + hex64(L.seed.nonce.hi);
                    if (!seeds.insert(sk).second) seeddup++;
                    std::string nk = hex64(L.seed.nonce.lo) + hex64(L.seed.nonce.hi);
                    if (!nonces.insert(nk).second) noncedup++;
                    nonce_lo_counts[L.seed.nonce.lo]++;
                    nonce_hi_counts[L.seed.nonce.hi]++;
                } else {
                    prodL++;
                }
                if (L.PC.empty()) emptyPC++;
                pc_count_hist[L.PC.size()]++;
                for (auto& p : L.PC) if (!pcs.insert(bytes_key(p.data(), 32)).second) pcdup++;
            }

            std::vector<pvac::Fp> sums(c.L.size(), pvac::Fp{0,0});
            if (!c.c0.empty()) sums[0] = c.c0[0];

            for (auto& e : c.E) {
                if (e.idx >= pk.powg_B.size()) idxbad++;
                bool wz = true; for (auto x : e.w) if (x.lo || x.hi) { wz = false; break; }
                if (wz) zeroW++;
                if (e.s.popcnt() == 0) zeroS++;
                sighist[e.s.popcnt()]++;
                if (e.s.nbits % 64 && (e.s.w.back() >> (e.s.nbits % 64))) s_tailbad++;
                if (!sigmas.insert(bytes_key((uint8_t*)e.s.w.data(), e.s.w.size() * 8)).second) sigdup++;
                if (!weights.insert(bytes_key(reinterpret_cast<const uint8_t*>(e.w.data()), e.w.size() * sizeof(pvac::Fp))).second) wdup++;

                // Skip fp_mul for now - just track
                if (e.ch == pvac::SGN_P) {
                    sums[e.layer_id].lo ^= e.w[0].lo; // placeholder
                    sums[e.layer_id].hi ^= e.w[0].hi;
                } else {
                    sums[e.layer_id].lo ^= e.w[0].lo;
                    sums[e.layer_id].hi ^= e.w[0].hi;
                }
            }
            for (auto x : sums) publicsum.insert(hex64(x.lo) + hex64(x.hi));
        }

        std::cout << "layers.total=" << totalL << " base=" << baseL << " prod=" << prodL
                  << " empty_PC=" << emptyPC << " repeated_seed=" << seeddup
                  << " repeated_nonce=" << noncedup << " repeated_PC=" << pcdup << "\n";
        std::cout << "edges.total=" << totalE << " idx_oob=" << idxbad
                  << " zero_weight=" << zeroW << " zero_sigma=" << zeroS
                  << " repeated_weight=" << wdup << " repeated_sigma=" << sigdup
                  << " sigma_tail_bits_nonzero=" << s_tailbad << "\n";
        std::cout << "sigma.popcount_range=" << sighist.begin()->first << ".." << sighist.rbegin()->first
                  << " distinct_popcounts=" << sighist.size()
                  << " public_layer_sums_distinct=" << publicsum.size() << "/" << totalL << "\n";

        std::cout << "\nPC count histogram:\n";
        for (auto [k, v] : pc_count_hist) std::cout << "  " << k << " PCs: " << v << " layers\n";

        std::cout << "\nnonce_lo duplicates (>1):\n";
        for (auto [k, v] : nonce_lo_counts) if (v > 1) std::cout << "  0x" << hex64(k) << ": " << v << "\n";
        std::cout << "nonce_hi duplicates (>1):\n";
        for (auto [k, v] : nonce_hi_counts) if (v > 1) std::cout << "  0x" << hex64(k) << ": " << v << "\n";

        return 0;
    } catch (const std::exception& e) {
        std::cerr << "ERROR: " << e.what() << "\n";
        return 1;
    }
}