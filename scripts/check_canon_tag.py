#!/usr/bin/env python3
import hashlib, struct

def sha256(data):
    return hashlib.sha256(data).digest()

def keygen_canon_tag(wallet_privkey):
    master = sha256(b'OCTRA_PVAC_MASTER_V1' + wallet_privkey)
    tag_seed = sha256(b'OCTRA_PVAC_TAG' + master)
    canon_tag = struct.unpack_from('<Q', tag_seed, 0)[0]
    return canon_tag

def keygen_prf_k(wallet_privkey):
    master = sha256(b'OCTRA_PVAC_MASTER_V1' + wallet_privkey)
    sk_seed = sha256(b'OCTRA_PVAC_SK' + master)
    # SeedableRng with the seed (AES-CTR)
    return (struct.unpack_from('<Q', sk_seed, 0)[0],
            struct.unpack_from('<Q', sk_seed, 8)[0],
            struct.unpack_from('<Q', sk_seed, 16)[0],
            struct.unpack_from('<Q', sk_seed, 24)[0])

target = 0x0760802093a19931
print(f"Target canon_tag: 0x{target:016x}")

tests = [
    ("SHA256(address)", hashlib.sha256(b'octC5eR9pLGKbpzTbDgHowkFt8HW7LZYb2gzehzxHamxuAZ').digest()),
    ("SHA256^2(address)", hashlib.sha256(hashlib.sha256(b'octC5eR9pLGKbpzTbDgHowkFt8HW7LZYb2gzehzxHamxuAZ').digest()).digest()),
    ("SHA256('octra')", hashlib.sha256(b'octra').digest()),
    ("SHA256('test')", hashlib.sha256(b'test').digest()),
    ("all zeros", b'\x00' * 32),
]

# Integer-based wallet_privkey (as in oracle)
for i in range(0, 100001):
    wpk = struct.pack('<i', i).ljust(32, b'\x00')
    ct = keygen_canon_tag(wpk)
    if ct == target:
        print(f"MATCH: wallet_privkey={i} canon_tag=0x{ct:016x}")
        prf_k = keygen_prf_k(wpk)
        print(f"  prf_k = [{prf_k[0]:016x}, {prf_k[1]:016x}, {prf_k[2]:016x}, {prf_k[3]:016x}]")
        break
    if i % 100000 == 0 and i > 0:
        print(f"  tested {i} integer wallets...")

# Also check: SHA256 of "wallet" type strings
import itertools
common_strings = [
    b'octra', b'OCTRA', b'octra-challenge', b'hfhe', b'HFHE',
    b'challenge', b'secret', b'octC5eR9pLGKbpzTbDgHowkFt8HW7LZYb2gzehzxHamxuAZ',
    b'', b'password', b'wallet', b'private', b'key', b'seed',
    b'dev@octra.org', b'octra.org', b'bounty',
]
for s in common_strings:
    wpk = hashlib.sha256(s).digest()
    ct = keygen_canon_tag(wpk)
    if ct == target:
        print(f"MATCH: SHA256('{s.decode(errors='replace')}') canon_tag=0x{ct:016x}")
