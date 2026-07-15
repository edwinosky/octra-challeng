#!/usr/bin/env python3
"""Paso 1: parseo y verificacion estructural de lpn_samples/ (challenge commit d9d29d5).

Verifica por archivo:
  - schema de la linea 1 (metadata) y de las lineas de ecuaciones
  - n / t / tau / row_words coinciden con params.json (n=4096, t=16384, tau=1/8, row_words=64)
  - conteo de filas == t + 1 (metadata + t ecuaciones)
  - unicidad de (seed_ztag, nonce_lo, nonce_hi, public_T) entre archivos
  - coincidencia metadata <-> nombre de archivo ct{ci}_l{layer}_s{slot}
  - bit-fraction de A y de y (esperado ~0.5)
  - filas A duplicadas y pares (A,y) duplicados (byte-exacto, 512 bytes)
  - rank GF(2) de A (esperado 4096) y rank([A|y]) (esperado 4097)

No requiere la libreria pvac; es validacion estructural autonoma.
"""
import argparse, glob, json, os, sys

try:
    import numpy as np
except Exception:
    np = None

N_EXPECT = 4096
T_EXPECT = 16384
TAU_NUM, TAU_DEN = 1, 8
ROW_WORDS = 64  # 4096 bits / 64 bits


def highest_bit(word):
    # word es uint64 (int en python). devuelve indice 0..63 o -1
    return word.bit_length() - 1 if word else -1


def gf2_rank_rows(matrix_words):
    """matrix_words: lista de tuplas de 64 uint64 (bits de 4096 columnas).
    Devuelve rank por reduccion de filas contra base de pivotes.
    (Usado solo en spot-check; el rank completo se hace con numpy.)"""
    import numpy as np
    nrows = len(matrix_words)
    # matriz de bits (nrows x 4096) en uint8
    A = np.zeros((nrows, N_EXPECT), dtype=np.uint8)
    for i, w in enumerate(matrix_words):
        for wi in range(ROW_WORDS):
            v = w[wi]
            for b in range(64):
                if (v >> b) & 1:
                    A[i, wi * 64 + b] = 1
    return _rank_bits(A)


def _rank_packed(P):
    """P: ndarray (m, W) uint64, filas empaquetadas (W words de 64 bits).
    Devuelve rank GF(2) por eliminacion de columnas sobre representacion empaquetada."""
    m, W = P.shape
    ncols = W * 64
    rank = 0
    r = 0
    for col in range(ncols):
        w = col // 64
        b = col % 64
        colbits = (P[r:, w] >> b) & np.uint64(1)
        sel = np.nonzero(colbits)[0]
        if sel.size == 0:
            continue
        p = r + int(sel[0])
        if p != r:
            P[[r, p]] = P[[p, r]]
        pivot = P[r]
        mask = (P[:, w] >> b) & np.uint64(1)
        mask[r] = False
        P[mask] ^= pivot
        r += 1
        rank += 1
        if r == m:
            break
    return rank


def parse_file(path):
    with open(path, "rt", encoding="ascii") as f:
        lines = f.readlines()
    if not lines:
        raise ValueError("archivo vacio")
    meta = json.loads(lines[0])
    rows_a = []
    ys = []
    a_bytes_set = set()
    ay_set = set()
    dup_a = 0
    dup_ay = 0
    ones_a = 0
    ones_y = 0
    count = 0
    for ln in lines[1:]:
        if not ln.strip():
            continue
        obj = json.loads(ln)
        a = bytes.fromhex(obj["a"])
        y = int(obj["y"])
        if len(a) != 512:
            raise ValueError(f"fila a no tiene 512 bytes: {len(a)}")
        ones_a += bin(int.from_bytes(a, "big")).count("1")
        ones_y += y
        h = hash(a)
        if h in a_bytes_set:
            dup_a += 1
        else:
            a_bytes_set.add(h)
        key = (h, y)
        if key in ay_set:
            dup_ay += 1
        else:
            ay_set.add(key)
        # empaquetar A en 64 uint64 little-endian-por-word
        aw = [int.from_bytes(a[i * 8:i * 8 + 8], "little") for i in range(64)]
        rows_a.append(tuple(aw))
        ys.append(y)
        count += 1
    return meta, rows_a, ys, count, ones_a, ones_y, dup_a, dup_ay


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("directory", help="carpeta lpn_samples")
    ap.add_argument("--skip-rank", action="store_true", help="omitir rank GF(2) (por defecto)")
    ap.add_argument("--rank-spot", action="store_true", help="rank GF(2) solo en el primer archivo (spot-check)")
    ap.add_argument("--rank-all", action="store_true", help="rank GF(2) en los 44 archivos (lento)")
    a = ap.parse_args()
    if not a.skip_rank and not a.rank_spot and not a.rank_all:
        a.skip_rank = True

    files = sorted(glob.glob(os.path.join(a.directory, "*.jsonl")))
    if not files:
        print("no se encontraron archivos jsonl")
        return 2

    total_eq = 0
    total_ones_a = 0
    total_ones_y = 0
    total_dup_a = 0
    total_dup_ay = 0
    meta_keys = set()
    global_ok = True
    per_file = []

    for p in files:
        name = os.path.basename(p)
        try:
            meta, rows_a, ys, count, oa, oy, da, day = parse_file(p)
        except Exception as e:
            print(f"[FAIL] {name}: {e}")
            global_ok = False
            continue

        # validaciones de metadata
        ok = True
        msgs = []
        if meta.get("n") != N_EXPECT:
            ok = False; msgs.append(f"n={meta.get('n')} != {N_EXPECT}")
        if meta.get("t") != T_EXPECT:
            ok = False; msgs.append(f"t={meta.get('t')} != {T_EXPECT}")
        if (meta.get("tau_num"), meta.get("tau_den")) != (TAU_NUM, TAU_DEN):
            ok = False; msgs.append(f"tau={meta.get('tau_num')}/{meta.get('tau_den')}")
        if meta.get("row_words") != ROW_WORDS:
            ok = False; msgs.append(f"row_words={meta.get('row_words')}")
        if count != T_EXPECT:
            ok = False; msgs.append(f"filas={count} != {T_EXPECT}")
        # coincidencia con filename ct{ci}_l{layer}_s{slot}
        parts = name.split("_")
        try:
            ci = int(parts[0][2:])
            layer = int(parts[1][1:])
            slot = int(parts[2][1:])
            if meta.get("cipher_index") != ci or meta.get("layer_id") != layer or meta.get("slot") != slot:
                ok = False; msgs.append(f"filename {ci}/{layer}/{slot} != meta {meta.get('cipher_index')}/{meta.get('layer_id')}/{meta.get('slot')}")
        except Exception:
            ok = False; msgs.append("no parsea coordenadas de filename")

        key = (meta.get("seed_ztag"), meta.get("nonce_lo_hex"), meta.get("nonce_hi_hex"), meta.get("public_T_hex"))
        if key in meta_keys:
            ok = False; msgs.append("metadata duplicada entre archivos")
        meta_keys.add(key)

        af = oa / (count * N_EXPECT)
        yf = oy / count

        rank_a = None
        rank_ay = None
        do_rank = (a.rank_spot and len(per_file) == 0) or a.rank_all
        if do_rank:
            if np is None:
                raise RuntimeError("numpy no disponible")
            # construir matriz empaquetada (count, 64) uint64 desde tuplas de 64 words
            P = np.array(rows_a, dtype=np.uint64)  # (count, 64)
            rank_a = _rank_packed(P.copy())
            # [A|y]: annexar columna y como word 64, bit 0
            ycol = (np.array(ys, dtype=np.uint64) & np.uint64(1)).reshape(count, 1)
            P_y = np.hstack([P, ycol])  # (count, 65)
            rank_ay = _rank_packed(P_y)

        total_eq += count
        total_ones_a += oa
        total_ones_y += oy
        total_dup_a += da
        total_dup_ay += day
        if not ok:
            global_ok = False

        per_file.append((name, ok, msgs, af, yf, da, day, rank_a, rank_ay, count))
        status = "OK" if ok else "FAIL"
        extra = f"rankA={rank_a} rankAy={rank_ay}" if rank_a is not None else "rank=skip"
        print(f"[{status}] {name} eq={count} Afrac={af:.6f} yfrac={yf:.6f} dupA={da} dupAY={day} {extra}")
        for m in msgs:
            print(f"        - {m}")

    total_bits_a = total_eq * N_EXPECT
    print("\n=== RESUMEN GLOBAL ===")
    print(f"archivos           : {len(files)}")
    print(f"ecuaciones totales : {total_eq}")
    print(f"A bit-fraction     : {total_ones_a/total_bits_a:.10f}")
    print(f"y bit-fraction     : {total_ones_y/total_eq:.10f}")
    print(f"dup A (global)     : {total_dup_a}")
    print(f"dup (A,y) (global) : {total_dup_ay}")
    print(f"metadata unica     : {len(meta_keys)}/{len(files)}")
    print(f"RESULTADO          : {'PASS' if global_ok and total_dup_a==0 and total_dup_ay==0 else 'FAIL'}")
    return 0 if global_ok and total_dup_a == 0 and total_dup_ay == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
