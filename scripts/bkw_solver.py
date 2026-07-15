#!/usr/bin/env python3
"""
LPN Solver attempts for n=4096, tau=1/8, 720k samples
"""
import numpy as np
import os

OUT_DIR = "scripts/lpn_data"

print("Loading LPN matrix...")
A = np.load(os.path.join(OUT_DIR, "A.npy"))
y = np.load(os.path.join(OUT_DIR, "y.npy"))
M, W = A.shape  # 720896, 64
N = 4096
print(f"Loaded A: {A.shape}, y: {y.shape}")

# Quick rank check on subset
print("\nQuick rank check on first 10000 rows...")
P = A[:10000].copy()
rank = 0
r = 0
for col in range(N):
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
    if r == 10000:
        break
print(f"rank(A[:10000]) = {rank}")

# Now try random subsample Gaussian elimination
print("\nTrying random square subsystems (Gaussian elimination)...")
np.random.seed(12345)

best_errors = N + 1
best_s = None

for trial in range(10):
    print(f"\nTrial {trial+1}/10...")
    idx = np.random.choice(M, N, replace=False)
    A_sub = A[idx]
    y_sub = y[idx]
    
    # Gaussian elimination on packed matrix
    P = A_sub.copy()
    y_vec = y_sub.copy().astype(np.uint64)
    P_aug = np.hstack([P, y_vec.reshape(N, 1)])
    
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
    
    print(f"  rank = {rank}")
    if rank < N:
        print("  Singular, skipping")
        continue
    
    # Back substitution
    s = np.zeros(N, dtype=np.uint8)
    for i in reversed(range(N)):
        col = pivot_cols[i]
        w = col // 64
        b = col % 64
        val = (P_aug[i, 64] >> 0) & 1
        # Check higher pivot columns
        row_data = P_aug[i, :64]
        for j in range(col + 1, N):
            w2 = j // 64
            b2 = j % 64
            if ((row_data[w2] >> b2) & 1) and s[j]:
                val ^= 1
        s[col] = val
    
    # Test on held-out samples
    test_size = 20000
    # Use samples not in idx
    all_idx = np.arange(M)
    mask = np.ones(M, dtype=bool)
    mask[idx] = False
    available = all_idx[mask]
    test_idx = np.random.choice(available, min(test_size, len(available)), replace=False)
    
    A_test = A[test_idx]
    y_test = y[test_idx]
    
    # Compute predictions
    pred = np.zeros(len(test_idx), dtype=np.uint8)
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
        pred[i] = val
    
    errors = np.sum(pred != y_test)
    error_rate = errors / len(test_idx)
    print(f"  Test errors: {errors}/{len(test_idx)} = {error_rate:.4f}")
    
    if error_rate < 0.25:  # Significantly better than 0.5
        print(f"  *** GOOD CANDIDATE! Error rate: {error_rate:.4f} ***")
        if errors < best_errors:
            best_errors = errors
            best_s = s.copy()
            print(f"  New best: {best_errors} errors")
            np.save(os.path.join(OUT_DIR, "candidate_s.npy"), best_s)

print(f"\nBest result: {best_errors} errors out of {test_size}")
if best_s is not None:
    print("Candidate saved!")
    
    # Verify on full dataset (sample)
    print("\nVerifying candidate on 100k random samples...")
    verify_idx = np.random.choice(M, 100000, replace=False)
    A_verify = A[verify_idx]
    y_verify = y[verify_idx]
    
    pred = np.zeros(100000, dtype=np.uint8)
    for i in range(100000):
        row = A_verify[i]
        val = 0
        for w_idx in range(W):
            word = row[w_idx]
            s_word = 0
            for b in range(64):
                col_idx = w_idx * 64 + b
                if col_idx < N and best_s[col_idx]:
                    s_word |= (1 << b)
            val ^= bin(word & s_word).count('1') & 1
        pred[i] = val
    
    errors = np.sum(pred != y_verify)
    print(f"Verification: {errors}/100000 = {errors/100000:.4f} error rate")
    if errors/100000 < 0.5:
        print("*** Candidate has correlation with true secret! ***")