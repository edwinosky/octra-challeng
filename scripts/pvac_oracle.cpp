// pvac_oracle.cpp - Oracle de prf_k (sin dependencia de field.hpp)
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <string>
#include <fstream>
#include <algorithm>
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include "pvac/core/pvac_compress.hpp"

#pragma comment(lib, "bcrypt.lib")

// ---------- store_le64 / load_le64 (de random.hpp) ----------
inline void store_le64(uint8_t * p, uint64_t x) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)((x >> (8 * i)) & 0xFF);
}
inline uint64_t load_le64(const uint8_t * p) {
    uint64_t x = 0;
    for (int i = 0; i < 8; i++) x |= (uint64_t)p[i] << (8 * i);
    return x;
}

// ---------- Sha256 (de hash.hpp, sin field/random) ----------
struct Sha256 {
    uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t ptr;
    static constexpr uint32_t K[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    };
    static uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }
    static uint32_t Ch(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (~x & z); }
    static uint32_t Maj(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (x & z) ^ (y & z); }
    static uint32_t S0(uint32_t x) { return rotr(x,2)^rotr(x,13)^rotr(x,22); }
    static uint32_t S1(uint32_t x) { return rotr(x,6)^rotr(x,11)^rotr(x,25); }
    static uint32_t s0(uint32_t x) { return rotr(x,7)^rotr(x,18)^(x>>3); }
    static uint32_t s1(uint32_t x) { return rotr(x,17)^rotr(x,19)^(x>>10); }
    void init() {
        h[0]=0x6a09e667;h[1]=0xbb67ae85;h[2]=0x3c6ef372;h[3]=0xa54ff53a;
        h[4]=0x510e527f;h[5]=0x9b05688c;h[6]=0x1f83d9ab;h[7]=0x5be0cd19;
        len=0;ptr=0;
    }
    void process(const uint8_t* p) {
        uint32_t w[64];
        for (int i=0;i<16;i++) w[i]=((uint32_t)p[4*i]<<24)|((uint32_t)p[4*i+1]<<16)|((uint32_t)p[4*i+2]<<8)|p[4*i+3];
        for (int i=16;i<64;i++) w[i]=s1(w[i-2])+w[i-7]+s0(w[i-15])+w[i-16];
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i=0;i<64;i++) {
            uint32_t T1=hh+S1(e)+Ch(e,f,g)+K[i]+w[i];
            uint32_t T2=S0(a)+Maj(a,b,c);
            hh=g;g=f;f=e;e=d+T1;d=c;c=b;b=a;a=T1+T2;
        }
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
    }
    void update(const void* data, size_t n) {
        const uint8_t* p = (const uint8_t*)data; len += n;
        while (n) { size_t take = std::min((size_t)64 - ptr, n);
            std::memcpy(buf+ptr,p,take); ptr+=take; p+=take; n-=take;
            if (ptr==64) { process(buf); ptr=0; }
        }
    }
    void finish(uint8_t out[32]) {
        uint64_t bitlen = len*8; uint8_t b0=0x80; update(&b0,1);
        uint8_t z=0; while(ptr!=56) update(&z,1);
        uint8_t be[8];
        for(int i=0;i<8;i++) be[7-i]=(uint8_t)(bitlen>>(i*8));
        update(be,8);
        for(int i=0;i<8;i++) {
            out[4*i]=(h[i]>>24)&0xFF;out[4*i+1]=(h[i]>>16)&0xFF;
            out[4*i+2]=(h[i]>>8)&0xFF;out[4*i+3]=h[i]&0xFF;
        }
    }
};

// ---------- helpers ----------
static std::vector<uint8_t> read_file(const char* path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) { std::fprintf(stderr, "cannot open %s\n", path); return {}; }
    size_t sz = (size_t)f.tellg();
    std::vector<uint8_t> buf(sz);
    f.seekg(0);
    f.read((char*)buf.data(), sz);
    return buf;
}

static uint64_t fnv1a_domain(const char* dom) {
    uint64_t h = 0xcbf29ce484222325ull;
    for (const char* p = dom; *p; ++p) {
        h ^= (uint64_t)(uint8_t)*p;
        h *= 0x100000001b3ull;
    }
    return h;
}

static std::string read_first_line(const std::string& path) {
    std::ifstream in(path);
    std::string line;
    std::getline(in, line);
    return line;
}

// ---------- AES-256-ECB (BCrypt) ----------
struct Aes256Ecb {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    uint8_t* keyobj = nullptr;
    size_t keyobj_sz = 0;

    bool init(const uint8_t key32[32]) {
        if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0) return false;
        if (BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUINT8)BCRYPT_CHAIN_MODE_ECB,
            sizeof(BCRYPT_CHAIN_MODE_ECB), 0) != 0) return false;
        DWORD ksz = 0, bsz = 0;
        BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUINT8)&ksz, sizeof(ksz), &bsz, 0);
        keyobj_sz = ksz;
        keyobj = new uint8_t[ksz];
        if (BCryptGenerateSymmetricKey(alg, &key, keyobj, ksz, (PUINT8)key32, 32, 0) != 0) return false;
        return true;
    }

    void encrypt_block(const uint8_t plain[16], uint8_t cipher[16]) {
        ULONG r = 0;
        BCryptEncrypt(key, (PUINT8)plain, 16, nullptr, nullptr, 0, cipher, 16, &r, 0);
    }

    ~Aes256Ecb() {
        if (key) BCryptDestroyKey(key);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
        delete[] keyobj;
    }
};

// ---------- AES-256-CTR ----------
struct AesCtr256Oracle {
    Aes256Ecb ecb;
    uint64_t ctr_val;
    alignas(16) uint64_t buf[2] = {0,0};
    bool has_buf = false;

    void init(const uint8_t key[32], uint64_t nonce) {
        ecb.init(key); ctr_val = nonce; has_buf = false;
    }

    void encrypt_ctr_block() {
        alignas(16) uint8_t ctr_block[16];
        std::memset(ctr_block, 0, 16);
        std::memcpy(ctr_block, &ctr_val, 8); // LE
        alignas(16) uint8_t enc[16];
        ecb.encrypt_block(ctr_block, enc);
        std::memcpy(buf, enc, 16);
        ++ctr_val;
    }

    uint64_t next_u64() {
        if (has_buf) { has_buf = false; return buf[1]; }
        encrypt_ctr_block(); has_buf = true; return buf[0];
    }

    void fill_u64(uint64_t* out, size_t n) {
        size_t i = 0;
        if (has_buf && n > 0) { out[0] = buf[1]; has_buf = false; i = 1; }
        for (; i + 1 < n; i += 2) { encrypt_ctr_block(); out[i] = buf[0]; out[i+1] = buf[1]; }
        if (i < n) { encrypt_ctr_block(); out[i] = buf[0]; has_buf = true; }
    }
};

// ---------- parse raw pubkey ----------
struct ParsedPk {
    uint64_t canon_tag;
    uint8_t H_digest[32];
};

static ParsedPk parse_pubkey_raw(const uint8_t* data, size_t len) {
    ParsedPk pk{}; size_t p = 0;
    auto u8= [&]() { return p<len?data[p++]:0; };
    auto i32=[&]() { int32_t v=0; for(int i=0;i<4;i++) v|=(int32_t)u8()<<(8*i); return v; };
    auto u64=[&]() { uint64_t v=0; for(int i=0;i<8;i++) v|=(uint64_t)u8()<<(8*i); return v; };
    auto f64=[&]() { uint64_t v=u64(); double d; std::memcpy(&d,&v,8); return d; };
    // header: PVAC(4) + ver(1) + tag(1)
    if(data[0]!=0x50||data[1]!=0x56||data[2]!=0x41||data[3]!=0x43){std::fprintf(stderr,"bad magic\n");return pk;}
    p=4; u8(); u8(); // skip ver,tag
    // params (write_params order in pvac_artifact_serialize.hpp)
    i32(); i32(); i32(); i32(); i32(); i32(); // 6 i32
    f64(); f64(); f64(); // 3 f64
    u64(); // edge_budget
    i32(); i32(); i32(); i32(); // lpn_n, t, tau_num, tau_den
    pk.canon_tag = u64();
    // H bitvecs
    size_t nH = (size_t)u64();
    for(size_t i=0;i<nH;i++){ u64();size_t nw=(size_t)u64();p+=nw*8; }
    // ubk.perm + inv
    size_t np=(size_t)u64();p+=np*4;
    size_t ni=(size_t)u64();p+=ni*4;
    // H_digest
    std::memcpy(pk.H_digest,data+p,32);p+=32;
    return pk;
}

// ---------- derive_aes_key ----------
static void derive_aes_key(const uint64_t prf_k[4], uint64_t canon_tag,
    const uint8_t H_digest[32], uint64_t ztag, uint64_t nonce_lo, uint64_t nonce_hi,
    const char* dom, uint8_t out_key[32], uint64_t& out_nonce)
{
    Sha256 h; h.init();
    for(int i=0;i<4;i++){ uint8_t b[8]; store_le64(b,prf_k[i]); h.update(b,8); }
    { uint8_t b[8]; store_le64(b,canon_tag); h.update(b,8); }
    h.update(H_digest,32);
    { uint8_t b[8]; store_le64(b,ztag); h.update(b,8); }
    { uint8_t b[8]; store_le64(b,nonce_lo); h.update(b,8); }
    { uint8_t b[8]; store_le64(b,nonce_hi); h.update(b,8); }
    uint64_t dom_hash = fnv1a_domain(dom);
    { uint8_t b[8]; store_le64(b,dom_hash); h.update(b,8); }
    h.finish(out_key);
    out_nonce = dom_hash ^ nonce_lo;
}

// ---------- check_prf_k : regenera 'a' y compara ----------
static bool check_prf_k(const uint64_t prf_k[4], const ParsedPk& pk,
    const std::string& sample_path, int check_rows, int row_words_hint)
{
    auto meta_str = read_first_line(sample_path);
    auto json_str = [&](const std::string& key) {
        std::string pat = "\""+key+"\":\"";
        size_t p=meta_str.find(pat); if(p==std::string::npos)return std::string();
        p+=pat.size(); size_t q=meta_str.find('"',p); return meta_str.substr(p,q-p);
    };
    auto json_u64 = [&](const std::string& key) -> uint64_t {
        std::string pat="\""+key+"\":"; size_t p=meta_str.find(pat);
        if(p==std::string::npos)return 0; p+=pat.size();
        size_t q=p; while(q<meta_str.size()&&meta_str[q]>='0'&&meta_str[q]<='9')++q;
        return std::stoull(meta_str.substr(p,q-p));
    };
    std::string dom=json_str("dom");
    uint64_t ztag=json_u64("seed_ztag");
    uint64_t nonce_lo=std::stoull(json_str("nonce_lo_hex"),nullptr,16);
    uint64_t nonce_hi=std::stoull(json_str("nonce_hi_hex"),nullptr,16);
    int row_words = row_words_hint > 0 ? row_words_hint : (int)json_u64("row_words");
    if (row_words <= 0) { std::fprintf(stderr,"bad row_words\n"); return false; }

    uint8_t aes_key[32]; uint64_t aes_nonce;
    derive_aes_key(prf_k,pk.canon_tag,pk.H_digest,ztag,nonce_lo,nonce_hi,dom.c_str(),aes_key,aes_nonce);

    AesCtr256Oracle prg; prg.init(aes_key,aes_nonce);
    std::vector<uint64_t> row_buf(row_words);

    // Pre-cargar todas las lineas
    std::ifstream sf(sample_path);
    std::vector<std::string> lines;
    std::string ln;
    while(std::getline(sf,ln)) lines.push_back(ln);
    sf.close();

    for (int r = 0; r < check_rows; r++) {
        prg.fill_u64(row_buf.data(), row_words);
        if ((size_t)r+2 > lines.size()) { std::fprintf(stderr,"not enough lines\n"); return false; }
        std::string pat="\"a\":\"";
        size_t ap=lines[r+1].find(pat); if(ap==std::string::npos)return false;
        ap+=pat.size(); size_t aq=lines[r+1].find('"',ap);
        std::string a_hex=lines[r+1].substr(ap,aq-ap);
        if ((size_t)a_hex.size() != (size_t)row_words * 16) return false;
        for (int wi=0;wi<row_words;wi++) {
            char expected[17];
            std::snprintf(expected,17,"%016llx",(unsigned long long)row_buf[wi]);
            if (a_hex.substr(wi*16,16)!=expected) return false;
        }
    }
    return true;
}

// ---------- keygen_from_seed ----------
static void keygen_from_seed_prf_k(const uint8_t wallet_privkey[32], uint64_t prf_k[4]) {
    uint8_t master[32];
    { Sha256 s; s.init(); s.update("OCTRA_PVAC_MASTER_V1",20); s.update(wallet_privkey,32); s.finish(master); }
    uint8_t sk_seed[32];
    { Sha256 s; s.init(); s.update("OCTRA_PVAC_SK",13); s.update(master,32); s.finish(sk_seed); }
    AesCtr256Oracle rng; rng.init(sk_seed,0);
    for(int i=0;i<4;i++) prf_k[i]=rng.next_u64();
}

// ---------- main ----------
int main(int argc, char** argv) {
    const char* challenge_dir = argc>1?argv[1]:".";
    std::string pk_path = std::string(challenge_dir)+"/hfhe-challenge/pk.bin";
    std::string sample_path = std::string(challenge_dir)+"/hfhe-challenge/lpn_samples/ct00_l0_s0_pvac_prf_r_1.jsonl";

    auto compressed = read_file(pk_path.c_str());
    if(compressed.empty()) return 1;

    auto raw = pvac::compress::unpack(compressed.data(),compressed.size());
    std::fprintf(stderr,"decompressed size: %zu\n",raw.size());
    std::fprintf(stderr,"first 8 raw bytes: ");
    for(int i=0;i<8&&i<(int)raw.size();i++)std::fprintf(stderr,"%02x",raw[i]);
    std::fprintf(stderr,"\n");

    auto pk = parse_pubkey_raw(raw.data(),raw.size());
    std::fprintf(stderr,"canon_tag: 0x%016llx\n",(unsigned long long)pk.canon_tag);
    std::fprintf(stderr,"H_digest: ");
    for(int i=0;i<32;i++) std::fprintf(stderr,"%02x",pk.H_digest[i]);
    std::fprintf(stderr,"\n");
    std::fprintf(stderr,"after H_digest\n");

    // NIST AES-256 test
    {
        uint8_t key[32]={0}, pt[16]={0}, ct[16];
        Aes256Ecb ecb; ecb.init(key); ecb.encrypt_block(pt,ct);
        uint8_t expected[16]={0xdc,0x95,0xc0,0x78,0xa2,0x40,0x89,0x89,0xad,0x48,0xa2,0x14,0x92,0x84,0x20,0x87};
        bool ok = std::memcmp(ct,expected,16)==0;
        std::fprintf(stderr,"NIST AES-256-ECB: %s\n",ok?"PASS":"FAIL");
        if(!ok){for(int i=0;i<16;i++)std::fprintf(stderr,"%02x",ct[i]);std::fprintf(stderr,"\n");return 1;}
    }

    // Leer metadatos y filas del sample (una sola vez)
    std::ifstream sf(sample_path);
    std::vector<std::string> all_lines;
    std::string ln2;
    while(std::getline(sf,ln2)) all_lines.push_back(ln2);
    sf.close();
    std::string meta_str = all_lines[0];
    auto json_str = [&](const std::string& key)->std::string {
        std::string pat="\""+key+"\":\""; size_t p=meta_str.find(pat);
        if(p==std::string::npos)return{}; p+=pat.size();
        size_t q=meta_str.find('"',p); return meta_str.substr(p,q-p);
    };
    auto json_u64 = [&](const std::string& key)->uint64_t{
        std::string pat="\""+key+"\":";size_t p=meta_str.find(pat);
        if(p==std::string::npos)return 0;p+=pat.size();
        size_t q=p;while(q<meta_str.size()&&meta_str[q]>='0'&&meta_str[q]<='9')++q;
        return std::stoull(meta_str.substr(p,q-p));
    };
    int row_words = (int)json_u64("row_words");
    std::string dom = json_str("dom");
    uint64_t ztag = json_u64("seed_ztag");
    uint64_t nonce_lo = std::stoull(json_str("nonce_lo_hex"),nullptr,16);
    uint64_t nonce_hi = std::stoull(json_str("nonce_hi_hex"),nullptr,16);
    std::fprintf(stderr,"row_words: %d dom: %s\n",row_words,dom.c_str());

    // Parsear filas a_hex
    std::vector<std::string> rows_a_hex;
    for(size_t ri=1;ri<all_lines.size();ri++){
        std::string pat="\"a\":\"";
        size_t ap=all_lines[ri].find(pat);
        if(ap==std::string::npos)break;
        ap+=pat.size(); size_t aq=all_lines[ri].find('"',ap);
        rows_a_hex.push_back(all_lines[ri].substr(ap,aq-ap));
    }
    std::fprintf(stderr,"  loaded %zu rows\n",rows_a_hex.size());

    // Bounded search wallet_privkey = 0..N
    const int N = argc>2?std::atoi(argv[2]):100000;
    std::fprintf(stderr,"Searching wallet_privkey 0..%d...\n",N);

    uint64_t prf_k[4];
    std::vector<uint64_t> row_buf2(row_words);
    int checkRows = (int)std::min((size_t)4, rows_a_hex.size());

    for(int i=0;i<N;i++){
        uint8_t wk[32]={0};
        std::memcpy(wk,&i,sizeof(i));
        keygen_from_seed_prf_k(wk,prf_k);
        
        // derive_aes_key
        uint8_t aes_key[32]; uint64_t aes_nonce;
        derive_aes_key(prf_k,pk.canon_tag,pk.H_digest,ztag,nonce_lo,nonce_hi,dom.c_str(),aes_key,aes_nonce);
        AesCtr256Oracle prg; prg.init(aes_key,aes_nonce);
        
        bool match = true;
        for(int r=0;r<checkRows;r++){
            prg.fill_u64(row_buf2.data(),row_words);
            if(row_buf2.size()!=(size_t)row_words){ match=false; break; }
            for(int wi=0;wi<row_words;wi++){
                char expected[17];
                std::snprintf(expected,17,"%016llx",(unsigned long long)row_buf2[wi]);
                if(rows_a_hex[r].substr(wi*16,16)!=expected){ match=false; break; }
            }
            if(!match) break;
        }
        if(match){
            std::fprintf(stderr,"MATCH! wallet_privkey=%d\n",i);
            std::printf("%d\n",i);
            return 0;
        }
        if(i%10000==0)std::fprintf(stderr,"  tested %d\n",i);
    }
    std::fprintf(stderr,"No match in first %d. Key likely from random keygen.\n",N);
    return 1;
}
