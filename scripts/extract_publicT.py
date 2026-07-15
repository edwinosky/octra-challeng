#!/usr/bin/env python3
"""Extract public_T from all cipher layers in the bundle and analyze structure."""

import struct
import sys
import os

# F(2^127 - 1) field
P = 2**127 - 1  # 170141183460469231731687303715884105727
MASK63 = 0x7FFFFFFFFFFFFFFF

def fp_from_u64(x):
    return x  # as integer (no hi part needed for small values)

def fp_add(a, b):
    r = a + b
    return r - P if r >= P else r

def fp_sub(a, b):
    return (a - b) % P

def fp_mul(a, b):
    return (a * b) % P

def fp_inv(a):
    return pow(a, P - 2, P)

def fp_from_words(lo, hi):
    # Fp deserialization: lo (64), hi (63+top bit)
    extra = hi >> 63
    hi &= MASK63
    val = (hi << 64) | lo
    val += extra
    if val >= P:
        val -= P
    return val

def fp_hex(x):
    return format(x, '032x')

def u64(data, pos):
    return struct.unpack_from('<Q', data, pos)[0], pos + 8

def u32(data, pos):
    return struct.unpack_from('<I', data, pos)[0], pos + 4

def u16(data, pos):
    return struct.unpack_from('<H', data, pos)[0], pos + 2

def u8(data, pos):
    return data[pos], pos + 1

def f64(data, pos):
    return struct.unpack_from('<d', data, pos)[0], pos + 8

def i32(data, pos):
    return struct.unpack_from('<i', data, pos)[0], pos + 4

def bitvec(data, pos):
    nbits, pos = u64(data, pos)
    nw, pos = u64(data, pos)
    words = []
    for _ in range(nw):
        w, pos = u64(data, pos)
        words.append(w)
    return {'nbits': nbits, 'words': words}, pos

def read_fp(data, pos):
    lo, pos = u64(data, pos)
    hi, pos = u64(data, pos)
    return fp_from_words(lo, hi), pos

def read_params(data, pos):
    B, pos = i32(data, pos)
    m_bits, pos = i32(data, pos)
    n_bits, pos = i32(data, pos)
    h_col_wt, pos = i32(data, pos)
    x_col_wt, pos = i32(data, pos)
    err_wt, pos = i32(data, pos)
    noise_entropy_bits, pos = f64(data, pos)
    tuple2_fraction, pos = f64(data, pos)
    depth_slope_bits, pos = f64(data, pos)
    edge_budget, pos = u64(data, pos)
    lpn_n, pos = i32(data, pos)
    lpn_t, pos = i32(data, pos)
    lpn_tau_num, pos = i32(data, pos)
    lpn_tau_den, pos = i32(data, pos)
    return {'B': B, 'm_bits': m_bits, 'n_bits': n_bits}, pos

def read_layer(data, pos):
    rule = u8(data, pos)[0]; pos = u8(data, pos)[1]
    layer = {'rule': 'BASE' if rule == 0 else ('PROD' if rule == 1 else f'UNK({rule})')}
    if rule == 0:  # BASE
        ztag, pos = u64(data, pos)
        nonce_lo, pos = u64(data, pos)
        nonce_hi, pos = u64(data, pos)
        layer['seed_ztag'] = ztag
        layer['nonce_lo'] = nonce_lo
        layer['nonce_hi'] = nonce_hi
    else:  # PROD
        pa, pos = u32(data, pos)
        pb, pos = u32(data, pos)
        layer['pa'] = pa
        layer['pb'] = pb
    nPC, pos = u64(data, pos)
    pc_points = []
    for _ in range(nPC):
        pt = data[pos:pos+32]; pos += 32
        pc_points.append(pt.hex())
    layer['PC'] = pc_points
    return layer, pos

def read_edge(data, pos):
    layer_id, pos = u32(data, pos)
    idx, pos = u16(data, pos)
    ch, pos = u8(data, pos)
    nw, pos = u64(data, pos)
    weights = []
    for _ in range(nw):
        w, pos = read_fp(data, pos)
        weights.append(w)
    s, pos = bitvec(data, pos)
    return {'layer_id': layer_id, 'idx': idx, 'ch': ch, 'w': weights, 's': s}, pos

def read_cipher(data, pos):
    # header: PVAC(4) + ver(1) + tag(1)
    if data[pos:pos+4] != b'PVAC':
        raise ValueError("bad cipher magic")
    pos += 4
    ver = data[pos]; pos += 1
    tag = data[pos]; pos += 1
    if tag != 0:  # TAG_CIPHER
        raise ValueError(f"not a cipher tag: {tag}")
    
    slots, pos = u64(data, pos)
    nL, pos = u64(data, pos)
    layers = []
    for _ in range(nL):
        L, pos = read_layer(data, pos)
        layers.append(L)
    nc, pos = u64(data, pos)
    c0 = []
    for _ in range(nc):
        v, pos = read_fp(data, pos)
        c0.append(v)
    nE, pos = u64(data, pos)
    edges = []
    for _ in range(nE):
        e, pos = read_edge(data, pos)
        edges.append(e)
    
    return {'slots': slots, 'layers': layers, 'c0': c0, 'edges': edges}, pos

def read_pubkey_raw(data, pos, verbose=False):
    if data[pos:pos+4] != b'PVAC':
        raise ValueError("bad magic")
    pos += 4
    ver = data[pos]; pos += 1
    tag = data[pos]; pos += 1
    
    prm, pos = read_params(data, pos)
    canon_tag, pos = u64(data, pos)
    nH, pos = u64(data, pos)
    H = []
    for _ in range(nH):
        bv, pos = bitvec(data, pos)
        H.append(bv)
    np, pos = u64(data, pos)
    perm = []
    for _ in range(np):
        v, pos = i32(data, pos)
        perm.append(v)
    ni, pos = u64(data, pos)
    inv = []
    for _ in range(ni):
        v, pos = i32(data, pos)
        inv.append(v)
    H_digest = data[pos:pos+32]; pos += 32
    omega_B, pos = read_fp(data, pos)
    ng, pos = u64(data, pos)
    powg_B = []
    for _ in range(ng):
        v, pos = read_fp(data, pos)
        powg_B.append(v)
    
    return {'prm': prm, 'canon_tag': canon_tag, 'H': H, 'perm': perm, 'inv': inv,
            'H_digest': H_digest, 'omega_B': omega_B, 'powg_B': powg_B}, pos

def public_layer_aggregate(pk, cipher, layer_id, slot):
    """Compute Σ w[slot] * powg_B[idx] * sign for edges of a layer."""
    acc = 0  # zero
    for e in cipher['edges']:
        if e['layer_id'] != layer_id:
            continue
        if slot >= len(e['w']):
            continue
        if e['idx'] >= len(pk['powg_B']):
            continue
        term = fp_mul(e['w'][slot], pk['powg_B'][e['idx']])
        if e['ch'] == 0:  # SGN_P
            acc = fp_add(acc, term)
        else:  # SGN_M
            acc = fp_sub(acc, term)
    return acc

def main():
    challenge_dir = sys.argv[1] if len(sys.argv) > 1 else 'hfhe-challenge'
    pk_path = os.path.join(challenge_dir, 'pk.bin')
    ct_path = os.path.join(challenge_dir, 'secret.ct')
    
    # Read pk
    with open(pk_path, 'rb') as f:
        compressed = f.read()
    
    # pk.bin uses PVAC compression (starts with 0xEC)
    # Use pre-decompressed pk_raw.bin
    raw_path = os.path.join(challenge_dir, 'pk_raw.bin')
    if os.path.exists(raw_path):
        with open(raw_path, 'rb') as f:
            raw = f.read()
        print(f"Using pre-decompressed pk_raw.bin: {len(raw)} bytes")
    else:
        print("ERROR: no pk_raw.bin found. Run decompress_pk.cpp first.")
        sys.exit(1)
    
    pos = 0
    pk, pos = read_pubkey_raw(raw, pos)
    print(f"PK: B={pk['prm']['B']} m_bits={pk['prm']['m_bits']} n_bits={pk['prm']['n_bits']}")
    print(f"    canon_tag=0x{pk['canon_tag']:016x}")
    print(f"    powg_B[0]={fp_hex(pk['powg_B'][0])}")
    
    # Read bundle
    with open(ct_path, 'rb') as f:
        bundle = f.read()
    
    magic = bundle[:16]
    print(f"\nBundle magic: {magic}")
    if magic != b'OCTRA-HFHE-BTY02':
        print("ERROR: bad bundle magic")
        sys.exit(1)
    
    pos = 16
    count, pos = u64(bundle, pos)
    print(f"Bundle: {count} ciphers")
    
    ciphers = []
    for i in range(count):
        n, pos = u64(bundle, pos)
        C, _ = read_cipher(bundle, pos)
        ciphers.append(C)
        pos += n
    
    if pos != len(bundle):
        print(f"WARNING: {len(bundle) - pos} trailing bytes")
    
    # Extract public_T
    print("\n=== public_T per layer ===")
    for ci, C in enumerate(ciphers):
        print(f"\nCipher {ci}: {len(C['layers'])} layers, {len(C['edges'])} edges, {C['slots']} slots")
        for li, L in enumerate(C['layers']):
            for si in range(C['slots']):
                T = public_layer_aggregate(pk, C, li, si)
                print(f"  L{li}S{si}: T={fp_hex(T)}")
    
    # Wrapped analysis: ct01-ct21 should be wrapped (2+ layers)
    print("\n=== WRAPPED ANALYSIS ===")
    for ci in range(1, len(ciphers)):
        C = ciphers[ci]
        if len(C['layers']) >= 2:
            T0 = public_layer_aggregate(pk, C, 0, 0)
            T1 = public_layer_aggregate(pk, C, 1, 0)
            Tsum = fp_add(T0, T1)
            Tdiff = fp_sub(T0, T1)
            Tprod = fp_mul(T0, T1)
            print(f"ct{ci:02d}: T0={fp_hex(T0)}")
            print(f"       T1={fp_hex(T1)}")
            print(f"       T0+T1={fp_hex(Tsum)}")
            print(f"       T0-T1={fp_hex(Tdiff)}")
            print(f"       T0*T1={fp_hex(Tprod)}")
            # If R0 == R1 (constant bug): T0+T1 = R*v, T0-T1 = R*(v+2m)
            # Check: T0+T1 should be small if R approx 1 and v is small
            # v is 15 bytes = 120 bits
            # But values here are Fp = 127 bits, so v*R ~ 127 bits
            # R ~ 127 bits random, so T0+T1 should be ~127 bits random
            print(f"       T0+T1 bitlen={Tsum.bit_length()}")
            
            # Extra layers
            for li in range(2, len(C['layers'])):
                T = public_layer_aggregate(pk, C, li, 0)
                print(f"       T{li}={fp_hex(T)}")
    
    # Length cipher analysis
    print("\n=== LENGTH CIPHER ANALYSIS ===")
    C0 = ciphers[0]
    T_len = public_layer_aggregate(pk, C0, 0, 0)
    print(f"ct00 T_len={fp_hex(T_len)}")
    print(f"ct00 bitlen={T_len.bit_length()}")
    
    # For each possible length, compute R = T_len / length
    # Then for each wrapped ct, check if T0+T1 = R * v has v in valid range
    
    # If R is CONSTANT across all layers:
    # T0_ct01 + T1_ct01 = R * v1
    # T0_ct02 + T1_ct02 = R * v2
    # So (T0_ct01 + T1_ct01) / (T0_ct02 + T1_ct02) = v1 / v2
    # But v1, v2 are unknown... we can't verify without knowing the plaintext
    
    # Check if the RATIO between sums is consistent with small values
    print("\n=== CONSTANT R CHECK ===")
    if len(ciphers) >= 3:
        S1 = fp_add(public_layer_aggregate(pk, ciphers[1], 0, 0),
                    public_layer_aggregate(pk, ciphers[1], 1, 0))
        S2 = fp_add(public_layer_aggregate(pk, ciphers[2], 0, 0),
                    public_layer_aggregate(pk, ciphers[2], 1, 0))
        ratio = fp_mul(S1, fp_inv(S2))
        print(f"ct01_sum / ct02_sum = {fp_hex(ratio)}")
        print(f"ct01_sum bitlen={S1.bit_length()}")
        print(f"ct02_sum bitlen={S2.bit_length()}")
        
        # If R is constant = 1: then sum = v (plaintext)
        # For ct01: sum = v1 (first 15 plaintext bytes)
        if S1 < 2**120:
            print("WARNING: ct01_sum < 2^120, possible if R=1 and v is small!")
        if S2 < 2**120:
            print("WARNING: ct02_sum < 2^120, possible if R=1 and v is small!")
    
    # Check if all sums are constant (same R*v for different v)
    # That would be suspicious
    sums = []
    for ci in range(1, len(ciphers)):
        C = ciphers[ci]
        if len(C['layers']) >= 2:
            T0 = public_layer_aggregate(pk, C, 0, 0)
            T1 = public_layer_aggregate(pk, C, 1, 0)
            S = fp_add(T0, T1)
            sums.append(S)
    
    if len(sums) >= 2:
        # Check if ALL sums are equal (would mean all v are 0, or R=0, both impossible)
        all_equal = all(s == sums[0] for s in sums)
        print(f"\nSums all equal: {all_equal}")
        if all_equal:
            print("WARNING: All T0+T1 equal! This is impossible with different v.")
        
        # Check pairwise ratios
        print("\nSum ratios:")
        for i, s1 in enumerate(sums):
            for j, s2 in enumerate(sums):
                if i < j:
                    ratio = fp_mul(s1, fp_inv(s2))
                    print(f"  ct{i+1:02d}_sum / ct{j+1:02d}_sum = {fp_hex(ratio)}")

if __name__ == '__main__':
    main()
