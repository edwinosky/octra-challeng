#!/usr/bin/env python3
"""
Build packed LPN matrix from all 44 samples.
Output: binary files for A matrix (720896 x 4096 bits) and y vector (720896 bits)
"""
import json, glob, struct, os, sys
import numpy as np

N = 4096
T = 16384
ROW_WORDS = N // 64  # 64

SAMPLES_DIR = "hfhe-challenge/lpn_samples"
OUT_DIR = "scripts/lpn_data"

os.makedirs(OUT_DIR, exist_ok=True)

# Collect all sample files in order
files = sorted(glob.glob(os.path.join(SAMPLES_DIR, "*.jsonl")))
print(f"Found {len(files)} sample files")

total_rows = 0
all_ztags = set()

for fpath in files:
    fname = os.path.basename(fpath)
    print(f"Processing {fname}...")
    with open(fpath, "r") as f:
        meta = json.loads(f.readline())
        # Verify metadata
        assert meta["n"] == N
        assert meta["t"] == T
        assert meta["tau_num"] == 1
        assert meta["tau_den"] == 8
        assert meta["row_words"] == ROW_WORDS
        
        # Count rows
        rows = 0
        for line in f:
            if line.strip():
                rows += 1
        assert rows == T, f"{fname}: expected {T} rows, got {rows}"
        total_rows += rows
        all_ztags.add(meta["seed_ztag"])
        print(f"  rows={rows}, ztag={meta['seed_ztag']}")

print(f"\nTotal equations: {total_rows}")
print(f"Unique ztags: {len(all_ztags)}")
assert total_rows == 44 * T

# Now build the packed matrix
# A: (total_rows, ROW_WORDS) uint64
# y: (total_rows,) uint8 (0 or 1)

A = np.zeros((total_rows, ROW_WORDS), dtype=np.uint64)
y = np.zeros(total_rows, dtype=np.uint8)

row_idx = 0
for fpath in files:
    fname = os.path.basename(fpath)
    with open(fpath, "r") as f:
        meta = json.loads(f.readline())
        for line in f:
            if not line.strip():
                continue
            obj = json.loads(line)
            a_hex = obj["a"]
            y_val = obj["y"]
            
            # Convert 1024 hex chars (512 bytes) to 64 uint64 little-endian
            a_bytes = bytes.fromhex(a_hex)
            assert len(a_bytes) == 512
            for w in range(ROW_WORDS):
                A[row_idx, w] = struct.unpack("<Q", a_bytes[w*8:(w+1)*8])[0]
            y[row_idx] = y_val
            row_idx += 1
    print(f"  loaded {fname}")

# Save
np.save(os.path.join(OUT_DIR, "A.npy"), A)
np.save(os.path.join(OUT_DIR, "y.npy"), y)

print(f"\nSaved A.npy: {A.shape} = {A.nbytes / 1e9:.2f} GB")
print(f"Saved y.npy: {y.shape} = {y.nbytes / 1e6:.2f} MB")

# Quick stats
print(f"\nMatrix stats:")
print(f"  A density: {np.count_nonzero(A) / A.size:.6f}")
print(f"  y mean: {y.mean():.6f}")

# Verify rank (quick check on subset)
print("\nQuick rank check on first 10000 rows...")
A_sub = A[:10000]
y_sub = y[:10000]

# Pack for GF(2) rank
# We'll do a simple Gaussian elimination on packed uint64
def gf2_rank_packed(P):
    """P: (m, 64) uint64. Return rank."""
    m, W = P.shape
    P = P.copy()
    rank = 0
    r = 0
    for col in range(W * 64):
        w = col // 64
        b = col % 64
        colbits = (P[r:, w] >> b) & 1
        sel = np.nonzero(colbits)[0]
        if sel.size == 0:
            continue
        p = r + int(sel[0])
        if p != r:
            P[[r, p]] = P[[p, r]]
        pivot = P[r].copy()
        mask = ((P[:, w] >> b) & 1).astype(bool)
        mask[r] = False
        P[mask] ^= pivot
        r += 1
        rank += 1
        if r == m:
            break
    return rank

print(f"  rank(A[:10000]) = {gf2_rank_packed(A_sub)}")
print(f"  rank([A|y][:10000]) = {gf2_rank_packed(np.hstack([A_sub, y_sub.reshape(-1,1).astype(np.uint64)]))}")