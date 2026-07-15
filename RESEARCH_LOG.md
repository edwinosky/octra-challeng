# RESEARCH LOG — HFHE Challenge v2 (OCTRA)

> Registro vivo de todo lo investigado, probado y ejecutado sobre el desafío
> OCTRA HFHE v2. Mantener actualizado para futuras sesiones.

---

## 0. Contexto del desafío

- **Repo oficial:** `octra-labs/hfhe-challenge` (local: `hfhe-challenge/`)
- **Implementación pinneada:** `octra-labs/pvac_hfhe_cpp@071b0e909c119de815e284b347c4bd979cb59ef3`
- **Asessment de KOL (Twitter):** local en `octra-hfhe-v2-security-assessment/`
- **Commit "hints" (11 jul):** `d9d29d5` añade `lpn_samples/` + `verify_lpn_sample_binding.cpp`

### Dos objetivos
1. **Principal (1M OCT):** recuperar plaintext de `secret.ct` (clave privada + metadata de wallet `octC5eR9pLGKb...`) usando solo archivos públicos.
2. **Lateral (criptoanálisis):** recuperar `S` del LPN `y = <A,S> xor e` con `n=4096`, `tau=1/8`. No descifra `secret.ct`.

### Hechos establecidos (de la investigación inicial)
- v2 cerró el oráculo de v1: `R_com` se omite y el texto se envuelve en 2 capas con máscaras independientes → `v = N0/R0 + N1/R1`.
- Plaintext length filtrado a **301–315 bytes** (22 ciphertexts = 1 longitud + 21 bloques de 15B).
- Wallet = 128-bit entropy → BIP39 12 palabras → `2^128` (infeasible).
- KOL: auditoría **negativa** rigurosa. Sin break público de ninguna superficie (subgrupo 337, tensor, Möbius, invariants, RNG histórico, forks/PRs).
- `lpn_samples`: **44 archivos JSONL**, 16.384 ecuaciones c/u, `n=4096`, `tau=1/8`, **720.896 ecuaciones totales**, 176 muestras/bit de secreto. Interpretación oficial: **un único secreto `S` compartido** (`SecKey::lpn_s_bits`).

### Caveats críticos del LPN (del KOL)
1. Recuperar `S` **NO descifra** `secret.ct` (no da `prf_k` 256-bit, ni streams Toeplitz, ni `R=r1*r2*r3`).
2. El verifier oficial `verify_lpn_sample_binding.cpp` **solo lee la línea 1 de metadata** (seed/nonce/public_T) y nunca autentica los cuerpos `(A,y)`. SHA256SUMS autentica archivos, pero no hay prueba de que cada cuerpo venga del cómputo real de la clave pinneada.
3. Validación de candidato `S` recomendada por KOL: **held-out test** (entrenar 43 archivos, predecir el 44º; S real → error ~1/8, S falsa → ~1/2).

### Entorno disponible
- Python 3.12 en `C:\Users\edwin\AppData\Local\Programs\Python\Python312\python.exe`
- Node v22.19.0
- NO está clonado `pvac_hfhe_cpp` (necesario para binding real a `secret.ct` y para reproducir `keygen`/`lpn.hpp`).

---

## 1. Decisión de ruta (paso a paso)

- **Paso 1 (actual):** parser standalone + verificación estructural de `lpn_samples` (schema, conteos, rank GF(2), bit-fraction, duplicados, consistencia de metadata con filename). Infra base para todo lo demás. ✅ en progreso
- **Paso 2:** prototipo de **coded-BKW de muestras restringidas** con `(n,t,tau)=(4096,720896,1/8)`; empezar con controles plantados reducidos `n=128/256/512`.
- **Paso 3:** si se recupera `S`, held-out test + investigar cadena `S → prf_k → R` en `pvac_hfhe_cpp`.

---

## 2. Bitácora de ejecuciones

### 2026-07-13 — Paso 1: parseo y verificación de `lpn_samples`
- Creado `scripts/lpn_verify.py` (Python 3.12 + numpy).
- Verifica por archivo: schema metadata, `n/t/tau/row_words`, conteo de filas (debe ser `t`+1), unicidad de seed/nonce/public_T entre archivos, coincidencia metadata↔filename (`ct{ci}_l{layer}_s{slot}`), bit-fraction de `A` y `y`, filas `A` duplicadas y pares `(A,y)` duplicados, y rank GF(2) de `A` y `[A|y]`.
- Rank GF(2) implementado con representación empaquetada uint64 (rápido). Flags: `--skip-rank` (default), `--rank-spot` (1 archivo), `--rank-all` (44 archivos, lento).
- **RESULTADO (estructural, 44/44 PASS):**
  - archivos = 44, ecuaciones totales = 720.896
  - A bit-fraction = 0.4999853779 ; y bit-fraction = 0.4996892756 (≈ 0.5, sin sesgo)
  - dup A = 0 ; dup (A,y) = 0 (byte-exacto, 512 bytes/fila)
  - metadata única = 44/44
  - **rank spot-check (ct00_l0): rank(A)=4096, rank([A|y])=4097** → confirma ruido presente (y no está en span(A)). Coincide con KOL.
- Conclusión: los `lpn_samples` son internamente consistentes y válidos como instancia LPN `n=4096, tau=1/8`. NO se verificó aún el binding real a `secret.ct` (requiere librería pvac, ver Pendientes).

### Notas de implementación
- Cada fila `a` son **512 bytes** = 4096 bits = 64 words uint64 little-endian. `y` es 0/1.
- El verifier oficial solo autentica metadata (seed/nonce/public_T), NO los cuerpos. Nuestro script valida cuerpos (duplicados, rank, bit-fraction) de forma autónoma.

---

## 3. Pendientes / notas
- Clonar `pvac_hfhe_cpp@071b0e9` para poder (a) reproducir binding real secret.ct↔lpn_samples y (b) entender `lpn_make_ybits` y la cadena S→prf_k.
- El binding a `secret.ct` requiere la librería pvac (no disponible en local aún).
- Para coded-BKW: memoria de `A` = 720.896 × 4096 bits / 8 ≈ 369 MB (solo lectura); factible.

---

## 4. ANÁLISIS DE LA CADENA S → prf_k → R (de `pvac_hfhe_cpp@071b0e9`) — HALLAZGO CLAVE

Clonado `pvac_hfhe_cpp` en `pvac_hfhe_cpp/` (sparse-checkout de `include/`, commit `071b0e9`).
Lectura de `include/pvac/crypto/{keygen,lpn}.hpp` y `core/types.hpp` y `ops/decrypt.hpp`.

### Cómo se genera cada máscara R (usado en descifrado)
```
prf_R(pk, sk, seed) = r1 * r2 * r3
  r_i = prf_R_core(pk, sk, seed, Dom::PRF_Ri)      # i = 1,2,3
  prf_R_core():
      ybits = lpn_make_ybits(pk, sk, seed, dom)    # dom = "pvac.prf.r.i"
      top   = AesCtr256( derive_aes_key(pk, sk, seed, Dom::TOEP) )   # 16499 bits
      (lo,hi) = toep_127(top, ybits)               # extracción Toeplitz
      return hash_to_fp_nonzero(lo, hi)
```

### Qué material secreto usa cada paso
- `derive_aes_key(pk, sk, seed, dom)` hashea: **`sk.prf_k`** (secreto 256-bit) + `pk.canon_tag` + `pk.H_digest` + `seed.{ztag,nonce.lo,nonce.hi}`.
  → Tanto las filas `A` de `lpn_make_ybits` como el vector `top` del Toeplitz dependen de **`prf_k`**, NO de `S`.
- `lpn_make_ybits` calcula `y[r] = <a_r(prf_k,seed), S> ^ e_r`, con `S = sk.lpn_s_bits` (4096 bits, muestreado UNA vez en `keygen`).
- `Dom::PRF_R1` = `"pvac.prf.r.1"` — **ES EXACTAMENTE el dominio de los `lpn_samples`** (metadata `dom:"pvac.prf.r.1"`).

### Consecuencia para el desafío (decisiva)
1. El `y` de cada muestra LPN **YA ES el `ybit`** que entra al Toeplitz para la máscara R1. Es decir: los labels del LPN son **públicos** en los samples; recuperar `S` no aporta nada que no tengamos ya para R1.
2. Para reconstruir cualquier máscara `R = toep_127(top, ybits)` falta SIEMPRE el vector `top`, que depende de **`prf_k`** (256-bit), nunca expuesto. Las máscaras R2/R3 ni siquiera tienen sus `ybits` en los samples.
3. Por tanto, **recuperar `S` del LPN no descifra `secret.ct`** y ni siquiera da ventaja adicional: el único secreto que falta para descifrar es `prf_k` (2^256, infactible).

### Conclusión estratégica
- El **bounty principal requiere `prf_k`** (o un fallo estructural del esquema HFHE). Con info pública actual, no hay vector conocido. El KOL lo confirmó con auditoría negativa exhaustiva.
- El **LPN lateral es esencialmente una "red herring" para el bounty**: OCTRA lo publicó como puzzle de criptoanálisis precisamente porque resolverlo NO compromete el secreto principal. Incluso resolviéndolo 100%, no se gana el bounty.
- Implicación para nuestra participación:
  - Intentar coded-BKW sobre el LPN = esfuerzo de investigación puro (reconocimiento/posible mérito), NO camino al bounty. Y a `n=4096, tau=1/8` con 720k muestras, el KOL lo declara "no demostrado factible".
  - Para el bounty, el único camino real sería encontrar un fallo no detectado por el KOL en el esquema de máscaras/Toeplitz/PRF, o debilidad en `prf_k`. No hay evidencia de ninguno.

### Estado de la pregunta "¿podemos participar y ganar?"
- **Ganar el bounty (1M OCT):** no factible con conocimiento/info pública actual. Requiere `prf_k`.
- **Resolver el LPN lateral:** único "ataque" con datos públicos, pero (a) no lleva al bounty y (b) probablemente infactible a esta escala.
- Recomendación: decidir si seguimos el LPN como ejercicio de investigación (Paso 2 coded-BKW) o si cerramos la vía del bounty y documentamos la conclusión.

---

## 5. Bitácora
### 2026-07-13 (cont.) — Clon de `pvac_hfhe_cpp` + análisis de cadena
- Clon (sparse, `include/`): `pvac_hfhe_cpp/` @ `071b0e9`. La red es lenta; el checkout completo expiró, se usó sparse-checkout de `include/`.
- Confirmado en fuente: `sk.lpn_s_bits` se muestrea una vez (S compartido, 4096 bits) → coincide con interpretación del KOL.
- Confirmado: `Dom::PRF_R1 == "pvac.prf.r.1"` == dominio de los LPN samples.
- Confirmado: `derive_aes_key` hashea `sk.prf_k` (256-bit) → máscaras R dependen de `prf_k`, no de `S`.
- **Conclusión:** LPN lateral no conduce al bounty; falta `prf_k`. Ver sección 4.

### 2026-07-14 — Oracle C++ funcional + descubrimiento clave
- **Leído `hfhe-challenge/source/hfhe_bounty_artifact.cpp:349-350`**: el challenge usa `keygen(prm, pk, sk)` (CSPRNG aleatorio del SO), **NO** `keygen_from_seed`. Esto confirma que `prf_k` tiene **256 bits de entropía real** — no hay búsqueda posible.
- **Oracle C++ (`scripts/pvac_oracle.cpp`)**: compila con MSVC 2022 (sin dependencia de `field.hpp` que requiere `__int128`). Usa:
  - `pvac::compress::unpack` de `pvac_hfhe_cpp` (decompressor real, range coder nativo) → extrae `canon_tag` y `H_digest` de `pk.bin`
  - SHA256 inline (port de `hash.hpp`, sin field.hpp)
  - AES-256-ECB via Windows BCrypt (validado contra NIST)
  - Simula `derive_aes_key` y `AesCtr256` exactamente como pvac
- **Validación del oráculo**: para cualquier `prf_k` candidato, regenera filas `a` de LPN y compara con `lpn_samples/ct00_l0_s0_pvac_prf_r_1.jsonl`
- **Búsqueda `keygen_from_seed`**: probados wallet_privkey = 0..100,000 en formato LE (32 bytes). Sin match (esperado, ya que no se usó `keygen_from_seed`).
- **Bug de decompressor JS**: el puerto del range coder tenía error de wraparound 32-bit. El C++ nativo produce `50564143...` (PVAC magic) correctamente. El JS producía `51ff...`.
- **Sin compilador C++ nativo**: MSVC no tiene `__int128` → no se puede compilar `pvac` completo (field.hpp). Pero `pvac_compress.hpp` es autónomo.
- **Estado actual**: el oráculo `prf_k` funciona, pero la entropía de 256 bits hace la búsqueda directa imposible. No se encontró fallo estructural que permita eludir `prf_k`.

---

## 6. Bitácora (cont.) — 2026-07-14: Análisis completo de secret.ct + intentos LPN + tests PRF

### 6.1 Parseo profundo de `secret.ct` (C++ standalone parser)
- **Herramientas creadas:** `scripts/parse_secret_ct.cpp`, `scripts/analyze_secret_ct.cpp` (compilados con MSVC 2022 + pvac_compress.hpp nativo).
- **Estructura confirmada:** 22 ciphertexts = 1 longitud + 21 bloques payload (15B c/u).
- **Cada ciphertext:** exactamente 2 capas BASE (sin capas PROD = depth 0), slots=1.
- **Totales:** 44 capas BASE, 44 PCs (Pedersen commitments), 1829 edges totales.
- **Semillas de capa:** 44 tuplas únicas (ztag, nonce_lo, nonce_hi). **Cero duplicados** de ztag, nonce_lo, nonce_hi.
- **Ztags:** todos 64-bit aleatorios independientes.
- **Sigma popcounts:** rango 3933–4236 (promedio ~4096 = m_bits/2).
- **Edge weights:** todos no-cero (1 weight vector no-cero por edge).
- **Canonicalidad:** bundle wire-canonical (aunque no verificado byte-a-byte por falta de serialize_cipher en parser minimal).

### 6.2 Binding real secret.ct ↔ lpn_samples confirmado
- Cross-referencia exhaustiva: las 44 entradas de metadata de `lpn_samples/*.jsonl` coinciden **exactamente** con las 44 capas BASE de secret.ct (cipher_index, layer_id, seed_ztag, nonce_lo, nonce_hi).
- Dominio LPN: `"pvac.prf.r.1"` = `Dom::PRF_R1` (máscara R1).
- **Conclusión:** los samples LPN son **precisamente** los ybits usados en la generación de R1 para cada capa de secret.ct.

### 6.3 Matriz LPN construida y persistida
- **Script:** `scripts/build_lpn_matrix.py` → `scripts/lpn_data/A.npy` (720896×64 uint64 = 370 MB), `y.npy` (720896 uint8 = 0.72 MB).
- **Verificación:** rank(A[:10000]) = 4096 (full), rank([A|y][:10000]) = 4097 (y ∉ span(A), ruido presente).
- **y bit-fraction:** 0.499689 (≈ 0.5).

### 6.4 Intentos de resolución LPN (n=4096, τ=1/8, M=720896)
| Método | Resultado |
|--------|-----------|
| Gaussian elimination en subsistemas 4096×4096 aleatorios (10 trials) | 50% error rate (random guessing). Rank a veces < 4096 (singular). |
| Column-wise correlation (200k samples) | Max \|corr\| = 0.00405 (esperado ~0.1875 para s[j]=1). Señal ahogada por ruido. |
| ISD en matriz combinada (5 trials) | 49.6–50.2% error rate. |
| Coded-BKW (implementación parcial) | Inviable en hardware actual (i3-9100F, 16GB RAM): buckets explosivos, ruido residual no decae suficiente. |

**Confirmación empírica del KOL:** LPN a estos parámetros **no es factible** con 720k muestras en CPU consumer. Se requeriría GPU/ASIC o avance algorítmico (LF2 optimizado, sieving, etc.).

### 6.5 Tests estadísticos en stream PRF (AES-256-CTR → Toeplitz)
- **Script:** `scripts/test_prf_stats.py` (usa PyCryptodome AES).
- **Métricas en 10000 bloques (640k bits):**
  - Bit bias: 0.500313 (esperado 0.5)
  - Correlation successive u64: 0.001236 (esperado ~0)
  - Hamming weight: mean=32.02, std=4.00 (binomial exacta)
  - Toeplitz top vector (16499 bits): ones fraction = 0.500091
  - Runs test, ApEn: consistentes con aleatoriedad.
- **Conclusión:** AES-256-CTR output **no muestra sesgos detectables**. Extracción Toeplitz hereda seguridad de AES. Sin `prf_k`, no hay vector de ataque en el stream.

### 6.6 Estado final de vectores de ataque

| Vector | Estado | Razón |
|--------|--------|-------|
| **Bounty principal (descifrar secret.ct)** | 🔴 BLOQUEADO | Requiere `prf_k` (256-bit OS CSPRNG via `keygen()`). No derivable de `S` ni de datos públicos. |
| **LPN lateral (recuperar S)** | 🟡 INFACTIBLE | n=4096, τ=1/8, 720k eqs → ruido ahoga señal. KOL negativo; nuestros tests confirman. |
| **Wallet seed brute-force** | ✅ DESCARTADO | Challenge usa `keygen()` no `keygen_from_seed()`. Probado 0..100k → sin match. |
| **Auditoría KOL (subgrupo 337, tensor, Möbius, invariants, RNG, forks/PRs)** | ✅ NEGATIVA | Sin hallazgos explotables. |
| **Bugs implementación / side-channels** | 🟢 SIN EVIDENCIA | PRF stats limpios; pvac_compress verificado; no paths expuestos. |

---

## 7. Archivos generados en esta sesión

| Archivo | Propósito |
|---------|-----------|
| `scripts/parse_secret_ct.cpp` | Parser minimal secret.ct + stats básicos |
| `scripts/analyze_secret_ct.cpp` | Extractor detallado seeds/nonces/PCs por capa |
| `scripts/build_lpn_matrix.py` | Constructor matriz LPN packed (A.npy, y.npy) |
| `scripts/bkw_solver.py`, `bkw_solver2.py` | Gaussian elimination / ISD / correlation attempts |
| `scripts/test_prf_stats.py` | Tests estadísticos AES-CTR + Toeplitz |
| `scripts/lpn_data/A.npy` (370 MB) | Matriz A completa para investigación futura |
| `scripts/lpn_data/y.npy` | Vector y completo |

---

## 8. Conclusión y recomendación

**No existe vector de ataque viable con conocimiento público actual y este hardware.**

- El **bounty principal** requiere `prf_k` (256-bit true entropy). La cadena `S → prf_k → R` es unidireccional y `prf_k` nunca se expone.
- El **LPN lateral** es un puzzle criptoanalítico genuino pero **inviable a n=4096, τ=1/8** con 720k muestras en CPU consumer. Requiere hardware especializado (GPU cluster) o breakthrough algorítmico.
- Auditoría KOL exhaustiva: **negativa en todas las superficies**.

**Recomendación:** Cerrar la vía del bounty. Mantener `scripts/lpn_data/` para investigación futura del LPN como ejercicio académico (posible implementación LF2 en GPU / sieving lattice). Documentar herramientas para reproducibilidad.

