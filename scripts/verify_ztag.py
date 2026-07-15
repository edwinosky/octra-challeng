import json, hashlib, struct

with open('hfhe-challenge/lpn_samples/ct00_l0_s0_pvac_prf_r_1.jsonl') as f:
    meta = json.loads(f.readline())

print('Metadata keys:', list(meta.keys()))
for k, v in meta.items():
    print(f'  {k}: {v}')

canon_tag = 0x0760802093a19931

def sha256_acc_u64(h, x):
    h.update(struct.pack('<Q', x))

nonce_lo = int(meta['nonce_lo_hex'], 16)
nonce_hi = int(meta['nonce_hi_hex'], 16)

# Verify ztag: SHA256("pvac.dom.ztag" || canon_tag || nonce.lo || nonce.hi)
h = hashlib.sha256()
h.update(b'pvac.dom.ztag')
sha256_acc_u64(h, canon_tag)
sha256_acc_u64(h, nonce_lo)
sha256_acc_u64(h, nonce_hi)
ztag_computed = struct.unpack('<Q', h.digest()[:8])[0]
print(f'\nztag from metadata: 0x{meta["seed_ztag"]:016x}')
print(f'ztag computed     : 0x{ztag_computed:016x}')
print(f'Match: {ztag_computed == meta["seed_ztag"]}')

# fnv1a
def fnv1a(s):
    h = 0xcbf29ce484222325
    for c in s:
        h ^= ord(c)
        h = (h * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return h

h1 = fnv1a("pvac.prf.r.1")
print(f'\nfnv1a("pvac.prf.r.1") = 0x{h1:016x}')
print(f'nonce_lo              = 0x{nonce_lo:016x}')
print(f'a_nonce = h1 ^ lo     = 0x{(h1 ^ nonce_lo):016x}')

# Verify H_digest used in derive_aes_key
H_digest = bytes.fromhex('601435f4977dd2a0c396bd96c7947fb884b602a52b6d7e0660b3fce3508497f5')
print(f'\nH_digest: {H_digest.hex()}')
ztag = meta["seed_ztag"]
dom_hash = fnv1a("pvac.prf.r.1")
nonce_lo_int = nonce_lo
nonce_hi_int = nonce_hi

print(f'\n--- derive_aes_key simulation (without prf_k) ---')
print(f'SHA256 input would be: prf_k(256b) || canon_tag(0x{canon_tag:016x}) || H_digest(32B) || ztag(0x{ztag:016x}) || nonce_lo(0x{nonce_lo_int:016x}) || nonce_hi(0x{nonce_hi_int:016x}) || dom_hash(0x{dom_hash:016x})')
print(f'AES-CTR nonce: dom_hash ^ nonce_lo = 0x{(dom_hash ^ nonce_lo_int):016x}')
