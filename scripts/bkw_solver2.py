#!/usr/bin/env python3
"""
Coded-BKW LPN Solver for n=4096, tau=1/8, M=720896
Optimized for CPU with 16GB RAM
"""
import numpy as np
import os, time, math

OUT_DIR = "scripts/lpn_data"

print("Loading LPN matrix...")
A = np.load(os.path.join(OUT_DIR, "A.npy"))
y = np.load(os.path.join(OUT_DIR, "y.npy"))
M, W = A.shape
N = 4096
print(f"M={M}, W={W}, N={N}")
print(f"y mean: {y.mean():.6f}")

# BKW Parameters (optimized for n=4096, tau=1/8, M=720k)
# Strategy: Use multiple block sizes
# Stage 1-2: b=11 (eliminate 22 bits)
# Stage 3-4: b=14 (eliminate 28 bits)
# Stage 5-6: b=16 (eliminate 32 bits)
# Stage 7-8: b=20 (eliminate 40 bits)
# Total eliminated: ~122 bits -> terminal dim ~3974
# Then LF2 / information set decoding on remaining

# For practical attack, we need to be smarter
# Let's try the "LF2" approach: find low-weight combinations

# Actually, given our compute constraints, let's try a different approach:
# Use the fact that we have 720k samples - much more than n
# We can do statistical decoding: for each bit of s, estimate its value

# Method: For each column j, compute correlation with y
print("\n=== Column-wise correlation analysis ===")
# Compute A[:,j] * y for each column (mod 2)
# If s[j] = 1, then A[:,j] correlates with y
# If s[j] = 0, no correlation

# Sample subset for speed (720k is large)
sample_idx = np.random.choice(M, min(200000, M), replace=False)
A_samp = A[sample_idx]
y_samp = y[sample_idx]
M_samp = len(sample_idx)

print(f"Using {M_samp} samples for correlation...")

# Compute correlation for each bit
correlations = np.zeros(N)
for j in range(N):
    w = j // 64
    b = j % 64
    col = ((A_samp[:, w] >> b) & 1).astype(np.uint8)
    # Correlation: P(col == y) - 0.5
    match = np.sum(col == y_samp) / M_samp
    correlations[j] = match - 0.5

# Sort by absolute correlation
idx_sorted = np.argsort(-np.abs(correlations))
print("Top 20 correlated bits:")
for k in range(20):
    j = idx_sorted[k]
    print(f"  s[{j}]: corr={correlations[j]:.6f}")

# Threshold
thresh = 0.01
candidates = np.where(np.abs(correlations) > thresh)[0]
print(f"\nBits with |corr| > {thresh}: {len(candidates)}")

# If we have strong candidates, fix them and recurse
# But with tau=1/8, correlation should be ~0.25 * s[j] (since (1-2*tau)=0.75, squared for pairwise)
# Wait: correlation of A[:,j] with y = (1-2*tau) * s[j] / 2 = 0.75/4/8 * s[j] / 2 = 0.375 * s[j]
# So for s[j]=1, expect corr ~ 0.1875? No, let me recalculate.
# y = <A, s> + e, e ~ Bernoulli(tau)
# For fixed j, E[y * A[:,j]] = E[ (sum_i A[:,i]*s[i] + e) * A[:,j] ] = s[j] + E[e*A[:,j]] = s[j] (since e independent)
# Wait, in GF(2): y = sum A_i s_i + e
# A_j * y = A_j * (sum A_i s_i + e) = A_j^2 s_j + sum_{i!=j} A_j A_i s_i + A_j e
# = s_j + sum_{i!=j} A_j A_i s_i + A_j e
# E[A_j * y] = s_j + 0 + 0 = s_j (since A_j independent of others)
# But this is mod 2. The probability P(A_j = y) = ?
# P(A_j = y) = P(A_j = sum A_i s_i + e)
# If s_j = 1: A_j = A_j + sum_{i!=j} A_i s_i + e => sum_{i!=j} A_i s_i + e = 0
# This happens with prob... this is messy.
# 
# Standard result: for LPN with noise tau, the correlation of A[:,j] with y is (1-2*tau) * s[j] / 2
# = (1 - 0.25) * s[j] / 2 = 0.375 * s[j]
# So for s[j]=1, expected correlation ~ 0.375
# Let's check our max correlation

max_corr = np.max(np.abs(correlations))
print(f"\nMax |corr|: {max_corr:.6f}")
print(f"Expected for s[j]=1: ~0.1875")

# The correlation is much weaker because of the sum over other s_i terms
# Let's try the standard BKW approach instead

print("\n=== Starting coded-BKW ===")

# BKW: Reduce dimension by eliminating variables through bucketing
# We'll process in blocks

def bkw_step(A_data, y_data, block_start, block_bits):
    """
    One BKW step: eliminate `block_bits` variables starting at `block_start`.
    Returns reduced (A_reduced, y_reduced).
    """
    N_curr = A_data.shape[1] * 64  # logical dimension
    # We only process columns block_start .. block_start+block_bits-1
    # Group rows by these bits
    buckets = defaultdict(list)
    
    for i in range(len(y_data)):
        row = A_data[i]
        # Extract block bits
        key = 0
        for b in range(block_bits):
            col = block_start + b
            w = col // 64
            bit = col % 64
            key |= ((row[w] >> bit) & 1) << b
        buckets[key].append(i)
    
    # Pair up rows in each bucket
    new_rows = []
    new_y = []
    for key, indices in buckets.items():
        # Pair adjacent
        for k in range(0, len(indices) - 1, 2):
            i1, i2 = indices[k], indices[k+1]
            new_row = A_data[i1] ^ A_data[i2]
            new_rows.append(new_row)
            new_y.append(y_data[i1] ^ y_data[i2])
    
    if not new_rows:
        return A_data, y_data
    
    A_new = np.array(new_rows, dtype=np.uint64)
    y_new = np.array(new_y, dtype=np.uint8)
    print(f"  Block {block_start}:{block_bits} -> {len(A_new)} rows (was {len(A_data)})")
    return A_new, y_new

# Given our constraints, let's try a simpler statistical approach:
# Use the fact that we have MANY samples - try to find a subset with lower effective noise

print("\n=== Trying statistical decoding with large subset ===")
# Take a large subset and try to find a good information set
# Use 50000 samples

subset_size = 50000
sub_idx = np.random.choice(M, subset_size, replace=False)
A_sub = A[sub_idx]
y_sub = y[sub_idx]

# Try to find an information set (4096 linearly independent rows with low noise)
# This is the LF1/LF2 approach - but we don't have time for full implementation

# Let's try something simpler: Poisson sampling + majority voting
# For each sample, compute prediction for s using majority over multiple equations

print("This is computationally intensive. Let me try a different approach:")
print("Using the 44 independent LPN samples (different seeds) as 44 views...")

# The 44 samples have DIFFERENT A matrices (different seeds)
# They all share the SAME secret S
# This is a multi-instance LPN - we can combine them!

# Load all samples individually
import glob, json

sample_files = sorted(glob.glob("hfhe-challenge/lpn_samples/ct*_l*_s*_pvac_prf_r_1.jsonl"))
print(f"Found {len(sample_files)} sample files")

# For each file, load A and y
all_As = []
all_ys = []
for f in sample_files:
    with open(f, 'r') as fp:
        lines = fp.readlines()
    meta = json.loads(lines[0])
    t = meta['t']
    row_words = meta['row_words']
    A_file = np.zeros((t, row_words), dtype=np.uint64)
    y_file = np.zeros(t, dtype=np.uint8)
    for i, line in enumerate(lines[1:]):
        obj = json.loads(line)
        a_hex = obj['a']
        A_file[i] = np.frombuffer(bytes.fromhex(a_hex), dtype=np.uint64)
        y_file[i] = obj['y']
    all_As.append(A_file)
    all_ys.append(y_file)
    print(f"  {os.path.basename(f)}: {t} equations")

# Now we have 44 different A matrices, same S
# Total equations: 720896
# We can combine them in a single large matrix

print("\n=== Combining all 44 samples ===")
A_combined = np.vstack(all_As)
y_combined = np.hstack(all_ys)
print(f"Combined: {A_combined.shape}, y: {y_combined.shape}")

# Save combined
np.save(os.path.join(OUT_DIR, "A_combined.npy"), A_combined)
np.save(os.path.join(OUT_DIR, "y_combined.npy"), y_combined)

# Now try a simple information set decoding on the combined matrix
# Pick random 4096 equations
print("\n=== ISD on combined matrix ===")
for trial in range(5):
    idx = np.random.choice(len(y_combined), N, replace=False)
    A_trial = A_combined[idx]
    y_trial = y_combined[idx]
    
    # Gaussian elimination
    P = A_trial.copy()
    P_aug = np.hstack([P, y_trial.reshape(N, 1).astype(np.uint64)])
    
    rank = 0
    r = 0
    pivot_cols = []
    for col in range(N):
        w = col // 64
        b = col % 64
        colbits = (P_aug[r:, w] >> b) & 1
        sel = np.nonzero(colbits)[0]
        if sel.size == 0:
            continue
        p = r + int(sel[0])
        if p != r:
            P_aug[[r, p]] = P_aug[[p, r]]
        pivot = P_aug[r].copy()
        mask = ((P_aug[:, w] >> b) & 1).astype(bool)
        mask[r] = False
        P_aug[mask] ^= pivot
        pivot_cols.append(col)
        r += 1
        rank += 1
        if r == N:
            break
    
    if rank < N:
        continue
    
    # Back sub
    s = np.zeros(N, dtype=np.uint8)
    for i in reversed(range(N)):
        col = pivot_cols[i]
        w = col // 64
        b = col % 64
        val = (P_aug[i, 64] >> 0) & 1
        row_data = P_aug[i, :64]
        for j in range(col + 1, N):
            w2 = j // 64
            b2 = j % 64
            if ((row_data[w2] >> b2) & 1) and s[j]:
                val ^= 1
        s[col] = val
    
    # Test
    test_idx = np.random.choice(len(y_combined), 20000, replace=False)
    test_idx = test_idx[~np.isin(test_idx, idx)]
    if len(test_idx) == 0:
        continue
    A_test = A_combined[test_idx]
    y_test = y_combined[test_idx]
    
    errors = 0
    for i in range(len(test_idx)):
        row = A_test[i]
        val = 0
        for w_idx in range(W):
            word = row[w_idx]
            s_word = 0
            for b in range(64):
                col_idx = w_idx * 64 + b
                if col_idx < N and s[col_idx]:
                    s_word |= (1 << b)
            val ^= bin(word & s_word).count('1') & 1
        if val != y_test[i]:
            errors += 1
    
    print(f"  Trial {trial}: errors={errors}/20000 ({errors/20000:.4f})")
    if errors < 5000:  # better than random
        print(f"  *** INTERESTING: {errors} errors ***")
        np.save(os.path.join(OUT_DIR, "candidate_s.npy"), s)
        break