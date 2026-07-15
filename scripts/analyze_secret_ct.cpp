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

namespace pvac {
struct Fp { uint64_t lo; uint64_t hi; };
struct BitVec { uint64_t nbits; std::vector<uint64_t> w; size_t popcnt() const { size_t c = 0; for (auto x : w) c += __popcnt64(x); return c; } };
struct Params { int B = 337; int m_bits = 8192; int n_bits = 16384; int h_col_wt = 192; int x_col_wt = 128; int err_wt = 128; double noise_entropy_bits = 120.0; double tuple2_fraction = 0.55; double depth_slope_bits = 16.0; size_t edge_budget = 1200000; int lpn_n = 4096; int lpn_t = 16384; int lpn_tau_num = 1; int lpn_tau_den = 8; double recrypt_lo = 0.48; double recrypt_hi = 0.52; int recrypt_rounds = 8; };
struct Nonce128 { uint64_t lo; uint64_t hi; };
struct Ubk { std::vector<int> perm; std::vector<int> inv; };
struct RSeed { uint64_t ztag; Nonce128 nonce; };
enum class RRule : uint8_t { BASE = 0, PROD = 1 };
struct Layer { RRule rule; RSeed seed; uint32_t pa = 0, pb = 0; std::array<uint8_t, 32> R_com = {}; std::vector<std::array<uint8_t, 32>> PC; };
enum EdgeSign : uint8_t { SGN_P = 0, SGN_M = 1 };
struct Edge { uint32_t layer_id; uint16_t idx; uint8_t ch; std::vector<Fp> w; BitVec s; };
struct Cipher { std::vector<Layer> L; std::vector<Edge> E; std::vector<Fp> c0; size_t slots = 1; };
struct PubKey { Params prm; uint64_t canon_tag = 0; std::vector<BitVec> H; Ubk ubk; std::array<uint8_t, 32> H_digest = {}; Fp omega_B = {}; std::vector<Fp> powg_B; };
}

namespace pvac_ser {
static constexpr uint8_t MAGIC[4] = {'P','V','A','C'};
static constexpr uint8_t VERSION = 0x03;
static constexpr uint8_t TAG_CIPHER = 0;
static constexpr uint8_t TAG_PUBKEY = 1;

struct Reader {
    const uint8_t* p; const uint8_t* end; bool failed = false; char error[128] = {0};
    Reader(const uint8_t* data, size_t len) : p(data), end(data + len) {}
    void fail(const char* msg) { if (!failed) { failed = true; std::snprintf(error, sizeof(error), "%s", msg); } }
    void need(size_t n) { if (failed) return; if (p + n > end) fail("truncated"); }
    uint8_t u8() { need(1); if (failed) return 0; return *p++; }
    uint16_t u16() { need(2); if (failed) return 0; uint16_t v = p[0] | (uint16_t)p[1] << 8; p += 2; return v; }
    uint32_t u32() { need(4); if (failed) return 0; uint32_t v = 0; for (int i = 0; i < 4; ++i) v |= (uint32_t)p[i] << (8 * i); p += 4; return v; }
    uint64_t u64() { need(8); if (failed) return 0; uint64_t v = 0; for (int i = 0; i < 8; ++i) v |= (uint64_t)p[i] << (8 * i); p += 8; return v; }
    int32_t i32() { return (int32_t)u32(); }
    double f64() { uint64_t bits = u64(); double v; std::memcpy(&v, &bits, 8); return v; }
    void raw(uint8_t* out, size_t n) { need(n); if (failed) { std::memset(out, 0, n); return; } std::memcpy(out, p, n); p += n; }
    size_t remaining() const { return (size_t)(end - p); }
    pvac::Fp fp() { uint64_t lo = u64(); uint64_t hi = u64() & ((1ULL << 63) - 1); return pvac::Fp{lo, hi}; }
    pvac::BitVec bitvec() { pvac::BitVec bv; bv.nbits = u64(); size_t nw = (size_t)u64(); need(nw * 8); if (failed) return bv; bv.w.resize(nw); for (size_t i = 0; i < nw; ++i) bv.w[i] = u64(); return bv; }
    uint8_t header(uint8_t expected_tag) { uint8_t m[4]; raw(m, 4); if (failed) return 0; if (std::memcmp(m, MAGIC, 4) != 0) { fail("bad magic"); return 0; } uint8_t ver = u8(); if (failed) return 0; if (ver != VERSION) { fail("bad version"); return 0; } uint8_t tag = u8(); if (failed) return 0; if (tag != expected_tag) { fail("wrong type tag"); return 0; } return ver; }
};

static pvac::Params read_params(Reader& r, uint8_t) {
    pvac::Params prm; prm.B = r.i32(); prm.m_bits = r.i32(); prm.n_bits = r.i32(); prm.h_col_wt = r.i32(); prm.x_col_wt = r.i32(); prm.err_wt = r.i32(); prm.noise_entropy_bits = r.f64(); prm.tuple2_fraction = r.f64(); prm.depth_slope_bits = r.f64(); prm.edge_budget = r.u64(); prm.lpn_n = r.i32(); prm.lpn_t = r.i32(); prm.lpn_tau_num = r.i32(); prm.lpn_tau_den = r.i32(); return prm;
}

static pvac::Layer read_layer(Reader& r, uint8_t) {
    pvac::Layer L; L.rule = static_cast<pvac::RRule>(r.u8());
    if (L.rule == pvac::RRule::BASE) { L.seed.ztag = r.u64(); L.seed.nonce.lo = r.u64(); L.seed.nonce.hi = r.u64(); }
    else { L.pa = r.u32(); L.pb = r.u32(); }
    size_t nPC = (size_t)r.u64(); r.need(nPC * 32); if (r.failed) return L; L.PC.resize(nPC); for (size_t i = 0; i < nPC; ++i) r.raw(L.PC[i].data(), 32); return L;
}

static pvac::Edge read_edge(Reader& r) {
    pvac::Edge e; e.layer_id = r.u32(); e.idx = r.u16(); e.ch = r.u8(); size_t nw = (size_t)r.u64(); r.need(nw * 16); if (r.failed) return e; e.w.resize(nw); for (size_t i = 0; i < nw; ++i) e.w[i] = r.fp(); e.s = r.bitvec(); return e;
}

static pvac::Cipher deserialize_cipher(const uint8_t* data, size_t len) {
    Reader r(data, len); r.header(TAG_CIPHER); pvac::Cipher C; C.slots = r.u64(); size_t nL = (size_t)r.u64(); r.need(nL * 8); if (!r.failed) { C.L.resize(nL); for (size_t i = 0; i < nL; ++i) C.L[i] = read_layer(r, VERSION); } size_t nc = (size_t)r.u64(); r.need(nc * 16); if (!r.failed) { C.c0.resize(nc); for (size_t i = 0; i < nc; ++i) C.c0[i] = r.fp(); } size_t nE = (size_t)r.u64(); r.need(nE * 8); if (!r.failed) { C.E.resize(nE); for (size_t i = 0; i < nE; ++i) C.E[i] = read_edge(r); } if (r.failed) throw std::runtime_error(r.error); return C;
}

static pvac::PubKey deserialize_pubkey_raw(const uint8_t* data, size_t len) {
    Reader r(data, len); r.header(TAG_PUBKEY); pvac::PubKey pk; pk.prm = read_params(r, VERSION); pk.canon_tag = r.u64(); size_t nH = (size_t)r.u64(); r.need(nH * 8); if (!r.failed) { pk.H.resize(nH); for (size_t i = 0; i < nH; ++i) pk.H[i] = r.bitvec(); } size_t np = (size_t)r.u64(); r.need(np * 4); if (!r.failed) { pk.ubk.perm.resize(np); for (size_t i = 0; i < np; ++i) pk.ubk.perm[i] = r.i32(); } size_t ni = (size_t)r.u64(); r.need(ni * 4); if (!r.failed) { pk.ubk.inv.resize(ni); for (size_t i = 0; i < ni; ++i) pk.ubk.inv[i] = r.i32(); } r.raw(pk.H_digest.data(), 32); pk.omega_B = r.fp(); size_t ng = (size_t)r.u64(); r.need(ng * 16); if (!r.failed) { pk.powg_B.resize(ng); for (size_t i = 0; i < ng; ++i) pk.powg_B[i] = r.fp(); } if (r.failed) throw std::runtime_error(r.error); return pk;
}

static pvac::PubKey deserialize_pubkey(const uint8_t* data, size_t len) {
    if (pvac::compress::is_packed(data, len)) { auto raw = pvac::compress::unpack(data, len); return deserialize_pubkey_raw(raw.data(), raw.size()); }
    return deserialize_pubkey_raw(data, len);
}
}

static std::vector<uint8_t> load_file(const std::string& path) { std::ifstream f(path, std::ios::binary); if (!f) throw std::runtime_error("cannot open " + path); return {std::istreambuf_iterator<char>(f), {}}; }
static uint64_t read_u64(const std::vector<uint8_t>& buf, size_t& pos) { if (pos + 8 > buf.size()) throw std::runtime_error("truncated"); uint64_t v = 0; for (int i = 0; i < 8; ++i) v |= (uint64_t)buf[pos++] << (8 * i); return v; }
static std::string hex64(uint64_t x) { std::ostringstream s; s << std::hex << std::setw(16) << std::setfill('0') << x; return s.str(); }
static std::string hex32(const uint8_t* p) { std::ostringstream s; s << std::hex << std::setfill('0'); for (int i = 0; i < 32; ++i) s << std::setw(2) << (int)p[i]; return s.str(); }

int main(int argc, char** argv) {
    try {
        std::string root = argc > 1 ? argv[1] : ".";
        auto pb = load_file(root + "/hfhe-challenge/pk.bin");
        auto cb = load_file(root + "/hfhe-challenge/secret.ct");
        auto pk = pvac_ser::deserialize_pubkey(pb.data(), pb.size());

        const std::array<uint8_t, 16> magic = {'O','C','T','R','A','-','H','F','H','E','-','B','T','Y','0','2'};
        if (cb.size() < 24 || !std::equal(magic.begin(), magic.end(), cb.begin())) throw std::runtime_error("bad bundle magic");
        size_t pos = 16; uint64_t count = read_u64(cb, pos);
        std::vector<pvac::Cipher> cts; std::vector<uint64_t> lens;
        for (uint64_t i = 0; i < count; ++i) { uint64_t n = read_u64(cb, pos); if (!n || n > cb.size() - pos) throw std::runtime_error("bad member length"); lens.push_back(n); cts.push_back(pvac_ser::deserialize_cipher(cb.data() + pos, (size_t)n)); pos += n; }
        if (pos != cb.size()) throw std::runtime_error("trailing bundle bytes");

        std::cout << "=== DETAILED SECRET.CT ANALYSIS ===\n";
        std::cout << "Total ciphertexts: " << count << "\n\n";

        // Track all layer seeds and nonces
        std::vector<std::tuple<int,int,uint64_t,uint64_t,uint64_t>> all_seeds; // ct_idx, layer_idx, ztag, nonce_lo, nonce_hi
        std::vector<std::string> all_pcs;
        std::map<uint64_t, std::vector<std::pair<int,int>>> ztag_to_loc;
        std::map<uint64_t, std::vector<std::pair<int,int>>> nonce_lo_to_loc;
        std::map<uint64_t, std::vector<std::pair<int,int>>> nonce_hi_to_loc;

        for (size_t ci = 0; ci < cts.size(); ++ci) {
            auto& c = cts[ci];
            std::cout << "CT[" << ci << "] bytes=" << lens[ci] << " layers=" << c.L.size() << " edges=" << c.E.size() << " slots=" << c.slots << "\n";
            for (size_t li = 0; li < c.L.size(); ++li) {
                auto& L = c.L[li];
                if (L.rule == pvac::RRule::BASE) {
                    std::cout << "  Layer[" << li << "] BASE: ztag=0x" << hex64(L.seed.ztag)
                              << " nonce_lo=0x" << hex64(L.seed.nonce.lo)
                              << " nonce_hi=0x" << hex64(L.seed.nonce.hi) << "\n";
                    all_seeds.emplace_back(ci, li, L.seed.ztag, L.seed.nonce.lo, L.seed.nonce.hi);
                    ztag_to_loc[L.seed.ztag].push_back({ci, li});
                    nonce_lo_to_loc[L.seed.nonce.lo].push_back({ci, li});
                    nonce_hi_to_loc[L.seed.nonce.hi].push_back({ci, li});
                } else {
                    std::cout << "  Layer[" << li << "] PROD: pa=" << L.pa << " pb=" << L.pb << "\n";
                }
                for (size_t pi = 0; pi < L.PC.size(); ++pi) {
                    std::string pc_hex = hex32(L.PC[pi].data());
                    all_pcs.push_back(pc_hex);
                    std::cout << "    PC[" << pi << "]: " << pc_hex << "\n";
                }
            }
            // Edge weight stats
            if (!c.E.empty()) {
                size_t min_w = SIZE_MAX, max_w = 0;
                for (auto& e : c.E) {
                    size_t w = 0; for (auto& x : e.w) if (x.lo || x.hi) w++;
                    if (w < min_w) min_w = w; if (w > max_w) max_w = w;
                }
                std::cout << "  Edge weight non-zero count range: " << min_w << ".." << max_w << "\n";
            }
            // Sigma popcount stats
            if (!c.E.empty()) {
                size_t min_s = SIZE_MAX, max_s = 0; size_t sum_s = 0;
                for (auto& e : c.E) { size_t p = e.s.popcnt(); if (p < min_s) min_s = p; if (p > max_s) max_s = p; sum_s += p; }
                std::cout << "  Sigma popcount range: " << min_s << ".." << max_s << " avg=" << (sum_s / c.E.size()) << "\n";
            }
        }

        // Check for duplicate ztags
        std::cout << "\n=== DUPLICATE ZTAG CHECK ===\n";
        bool found_dup = false;
        for (auto& [ztag, locs] : ztag_to_loc) {
            if (locs.size() > 1) {
                std::cout << "ZTAG 0x" << hex64(ztag) << " appears " << locs.size() << " times:\n";
                for (auto [ci, li] : locs) std::cout << "  CT[" << ci << "] Layer[" << li << "]\n";
                found_dup = true;
            }
        }
        if (!found_dup) std::cout << "No duplicate ztags found.\n";

        // Check for duplicate nonces
        std::cout << "\n=== DUPLICATE NONCE_LO CHECK ===\n";
        found_dup = false;
        for (auto& [nlo, locs] : nonce_lo_to_loc) {
            if (locs.size() > 1) {
                std::cout << "NONCE_LO 0x" << hex64(nlo) << " appears " << locs.size() << " times:\n";
                for (auto [ci, li] : locs) std::cout << "  CT[" << ci << "] Layer[" << li << "]\n";
                found_dup = true;
            }
        }
        if (!found_dup) std::cout << "No duplicate nonce_lo found.\n";

        std::cout << "\n=== DUPLICATE NONCE_HI CHECK ===\n";
        found_dup = false;
        for (auto& [nhi, locs] : nonce_hi_to_loc) {
            if (locs.size() > 1) {
                std::cout << "NONCE_HI 0x" << hex64(nhi) << " appears " << locs.size() << " times:\n";
                for (auto [ci, li] : locs) std::cout << "  CT[" << ci << "] Layer[" << li << "]\n";
                found_dup = true;
            }
        }
        if (!found_dup) std::cout << "No duplicate nonce_hi found.\n";

        // PC analysis
        std::cout << "\n=== PC ANALYSIS ===\n";
        std::cout << "Total PCs: " << all_pcs.size() << "\n";
        std::set<std::string> unique_pcs(all_pcs.begin(), all_pcs.end());
        std::cout << "Unique PCs: " << unique_pcs.size() << "\n";
        if (unique_pcs.size() != all_pcs.size()) {
            std::cout << "DUPLICATE PCs FOUND:\n";
            std::map<std::string, int> pc_count;
            for (auto& pc : all_pcs) pc_count[pc]++;
            for (auto& [pc, cnt] : pc_count) if (cnt > 1) std::cout << "  " << pc << " x" << cnt << "\n";
        }

        // Check if ztags follow the expected prg_layer_ztag pattern
        std::cout << "\n=== ZTAG VALIDATION ===\n";
        int ztag_mismatches = 0;
        for (auto& [ci, li, ztag, nlo, nhi] : all_seeds) {
            // We can't compute prg_layer_ztag without the full pvac library, but we can note the pattern
            // Expected: ztag = prg_layer_ztag(canon_tag, nonce)
        }
        std::cout << "Canon tag: 0x" << hex64(pk.canon_tag) << "\n";
        std::cout << "Total base layers: " << all_seeds.size() << "\n";

        // Output summary for cross-reference with LPN samples
        std::cout << "\n=== LAYER SEEDS FOR LPN CROSS-REFERENCE ===\n";
        for (auto& [ci, li, ztag, nlo, nhi] : all_seeds) {
            std::cout << "CT" << ci << "_L" << li << ": ztag=0x" << hex64(ztag) << " nonce=0x" << hex64(nlo) << "_" << hex64(nhi) << "\n";
        }

        return 0;
    } catch (const std::exception& e) {
        std::cerr << "ERROR: " << e.what() << "\n";
        return 1;
    }
}