#!/usr/bin/env node
// Oráculo prf_k usando los lpn_samples como verificador exacto.
// Idea (de fuente pvac_hfhe_cpp@071b0e9):
//   - derive_aes_key() solo hashea sk.prf_k + datos PUBLICOS (canon_tag, H_digest, seed, dom).
//   - Las filas 'a' del LPN = AES-256-CTR( derive_aes_key(prf_k, ...) ) por fila.
//   - Por tanto, dado un candidato prf_k, podemos regenerar 'a' y comparar con las muestras públicas.
// Si coinciden -> prf_k es correcto -> se puede reconstruir todo el secreto (keygen_from_seed) y descifrar.

const fs = require('fs');
const crypto = require('crypto');

// ---------- helpers ----------
function le64(buf, off) {
  return buf.readUInt32LE(off) + (buf.readUInt32LE(off + 4) * 0x100000000);
}
function le64fromBytes(b) {
  let x = 0n;
  for (let i = 7; i >= 0; i--) x = (x << 8n) | BigInt(b[i]);
  return x;
}
function sha256(buf) { return crypto.createHash('sha256').update(buf).digest(); }

// FNV-1a (64-bit) sobre los bytes del dominio, igual que fnv1a_domain en C++
function fnv1a_domain(dom) {
  let h = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  const mask = 0xffffffffffffffffn;
  for (let i = 0; i < dom.length; i++) {
    h ^= BigInt(dom.charCodeAt(i)); h &= mask;
    h = (h * prime) & mask;
  }
  return h;
}

// ---------- range decoder (port de pvac_compress.hpp) ----------
function makePredictor() {
  const rate_table = new Array(256);
  for (let i = 0; i < 256; i++) rate_table[i] = (32768 / (i + i + 3)) | 0;
  // AdaptiveState matrix: 0x10000 estados
  const ctx = new Array(0x10000);
  for (let i = 0; i < 0x10000; i++) {
    const s = i & 255;
    let w = (s & 1) * 2 + (s & 2) + ((s >> 2) & 1) + ((s >> 3) & 1) +
            ((s >> 4) & 1) + ((s >> 5) & 1) + ((s >> 6) & 1) + ((s >> 7) & 1) + 3;
    ctx[i] = (w << 28) | 6;
  }
  let order = new Array(256).fill(0x66);
  let prev = 0;
  function predict() {
    const s = (prev << 8) | order[prev];
    return ctx[s] >>> 16; // p
  }
  function update(bit) {
    const s = (prev << 8) | order[prev];
    let cnt = ctx[s] & 255;
    let p = ctx[s] >>> 14;
    if (cnt < 90) {
      ctx[s] = (ctx[s] + 1) & 0xffffffff;
      // C++: int add = ((bit<<18) - p) * rate_table[cnt]; (truncado a int32)
      const prod = ((bit << 18) - p) * rate_table[cnt];
      const add = prod | 0; // emular int32
      ctx[s] = (ctx[s] + (add & 0xffffff00)) & 0xffffffff;
    }
    let o = order[prev];
    o = (o + o + bit) & 255;
    order[prev] = o;
    prev = (prev + prev + bit) & 255;
    if (prev >= 256) prev = 0;
  }
  return { predict, update };
}

function decompress(data) {
  if (data[0] !== 0xEC) throw new Error('not packed');
  const orig_sz = (data[1] << 24) | (data[2] << 16) | (data[3] << 8) | data[4];
  let pos = 5;
  const src_len = data.length;
  let lo = 0, hi = 0xffffffff;
  let code = 0;
  for (let i = 0; i < 4; i++) { code = (code << 8) | (pos < src_len ? data[pos++] : 0); }
  const pred = makePredictor();
  function next_byte() { return pos < src_len ? data[pos++] : 0; }
  function decode_bit() {
    const p = pred.predict();
    const span = (hi - lo) >>> 0;
    const mid = (lo + (((span >>> 16) * p) >>> 0) + ((((span & 0xffff) * p) >>> 16)) >>> 0) & 0xffffffff;
    let bit;
    if (code <= mid) { bit = 1; hi = mid; } else { bit = 0; lo = (mid + 1) >>> 0; }
    pred.update(bit);
    while (((lo ^ hi) & 0xff000000) === 0) {
      lo = (lo << 8) & 0xffffffff;
      hi = ((hi << 8) | 255) & 0xffffffff;
      code = ((code << 8) | next_byte()) & 0xffffffff;
    }
    return bit;
  }
  function decode_byte() {
    if (!decode_bit()) return -1;
    let b = 1;
    while (b < 256) b = (b + b + decode_bit());
    return b - 256;
  }
  const out = Buffer.alloc(orig_sz);
  let n = 0;
  while (n < orig_sz) {
    const b = decode_byte();
    if (b < 0) break;
    out[n++] = b;
  }
  return out;
}

// ---------- parse pk.bin (raw pubkey) -> canon_tag, H_digest ----------
function parsePubkey(raw) {
  let p = 0;
  function u8() { return raw[p++]; }
  function u32() { const v = raw.readUInt32LE(p); p += 4; return v; }
  function i32() { return u32() | 0; }
  function u64() { const v = le64(raw, p); p += 8; return v; }
  function fp() { const lo = u64(); const hi = u64() & 0x7fffffffffffffffn; return { lo, hi }; }
  function bitvec() {
    const nbits = u64(); const nwords = u64();
    p += nwords * 8;
    return { nbits, nwords };
  }
  // header
  if (raw[0] !== 0x50 || raw[1] !== 0x56 || raw[2] !== 0x41 || raw[3] !== 0x43) throw new Error('bad magic');
  p = 4; const ver = u8(); const tag = u8();
  if (tag !== 1) throw new Error('not pubkey tag ' + tag);
  // params (14 campos): 6 i32, 3 f64, 1 u64, 4 i32
  const B = i32(); const m_bits = i32(); const n_bits = i32();
  const h_col_wt = i32(); const x_col_wt = i32(); const err_wt = i32();
  p += 3 * 8; // 3 f64
  const edge_budget = u64();
  const lpn_n = i32(); const lpn_t = i32(); const lpn_tau_num = i32(); const lpn_tau_den = i32();
  const canon_tag = u64();
  // H
  const nH = u64();
  for (let i = 0; i < nH; i++) bitvec();
  // ubk.perm
  const np = u64(); p += np * 4;
  // ubk.inv
  const ni = u64(); p += ni * 4;
  // H_digest 32 bytes
  const H_digest = raw.slice(p, p + 32); p += 32;
  // omega_B + powg_B se ignoran
  return { B, m_bits, n_bits, lpn_n, lpn_t, lpn_tau_num, lpn_tau_den, canon_tag, H_digest };
}

// ---------- derive_aes_key ----------
function derive_aes_key(prf_k, canon_tag, H_digest, seed, dom) {
  // prf_k: array de 4 uint64 (como enteros JS o BigInt). canon_tag: uint64. seed: {ztag, nonce_lo, nonce_hi}
  const h = crypto.createHash('sha256');
  function acc_u64(x) {
    const b = Buffer.alloc(8);
    // little-endian
    let v = BigInt.asUintN(64, BigInt(x));
    for (let i = 0; i < 8; i++) { b[i] = Number(v & 0xffn); v >>= 8n; }
    h.update(b);
  }
  for (let i = 0; i < 4; i++) acc_u64(prf_k[i]);
  acc_u64(canon_tag);
  h.update(H_digest);
  acc_u64(seed.ztag);
  acc_u64(seed.nonce_lo);
  acc_u64(seed.nonce_hi);
  const dom_hash = fnv1a_domain(dom);
  acc_u64(dom_hash);
  const out_key = h.digest(); // 32 bytes
  const out_nonce = (BigInt.asUintN(64, BigInt(dom_hash)) ^ BigInt.asUintN(64, BigInt(seed.nonce_lo))) & 0xffffffffffffffffn;
  return { out_key, out_nonce };
}

// ---------- AES-256-CTR igual a pvac AesCtr256 ----------
// ctr = (hi=0, lo=nonce); bloque j = ECB(key, ctr+j); salida = [low64, high64] little-endian.
function aes256_ctr_keystream(key, nonce, nbytes) {
  const iv = Buffer.alloc(16);
  // bytes[0..7] = nonce little-endian, bytes[8..15] = 0
  let v = BigInt.asUintN(64, BigInt(nonce));
  for (let i = 0; i < 8; i++) { iv[i] = Number(v & 0xffn); v >>= 8n; }
  const ecb = crypto.createCipheriv('aes-256-ecb', key, null);
  ecb.setAutoPadding(false);
  const out = Buffer.alloc(nbytes);
  let off = 0;
  let ctrVal = BigInt.asUintN(64, BigInt(nonce));
  const block = Buffer.alloc(16);
  while (off < nbytes) {
    // construir bloque de contador (lo=ctrVal, hi=0) little-endian
    let tmp = ctrVal;
    for (let i = 0; i < 8; i++) { block[i] = Number(tmp & 0xffn); tmp >>= 8n; }
    block[8] = 0; block[9] = 0; block[10] = 0; block[11] = 0; block[12] = 0; block[13] = 0; block[14] = 0; block[15] = 0;
    const enc = Buffer.concat([ecb.update(block), ecb.finalize()]);
    const take = Math.min(16, nbytes - off);
    enc.copy(out, off, 0, take);
    off += take;
    ctrVal = (ctrVal + 1n) & 0xffffffffffffffffn;
  }
  return out;
}

// NOTA: pvac almacena cada uint64 del keystream como 8 bytes little-endian, y la fila 'a' es
// exactamente esos bytes. El keystream de AES-CTR arriba YA está en ese orden de bytes, así que
// la fila r de 'a' = keystream[r*512 .. r*512+512).

// ---------- cargar lpn sample ----------
function loadSample(path) {
  const lines = fs.readFileSync(path, 'utf8').split('\n');
  const meta = JSON.parse(lines[0]);
  return { meta, lines };
}

// regenera las filas 'a' para un archivo dado un prf_k; compara con publicado.
// Solo compara las primeras `checkRows` filas para velocidad.
function checkPrfK(prf_k, pk, samplePath, checkRows) {
  const { meta } = loadSample(samplePath);
  const seed = {
    ztag: BigInt(meta.seed_ztag),
    nonce_lo: BigInt('0x' + meta.nonce_lo_hex),
    nonce_hi: BigInt('0x' + meta.nonce_hi_hex),
  };
  const { out_key, out_nonce } = derive_aes_key(prf_k, pk.canon_tag, pk.H_digest, seed, meta.dom);
  const s_words = meta.row_words; // 64
  const bytesPerRow = s_words * 8; // 512
  const need = checkRows * bytesPerRow;
  const ks = aes256_ctr_keystream(out_key, out_nonce, need);
  const lines = fs.readFileSync(samplePath, 'utf8').split('\n');
  for (let r = 0; r < checkRows; r++) {
    const obj = JSON.parse(lines[r + 1]);
    const got = ks.slice(r * bytesPerRow, r * bytesPerRow + bytesPerRow).toString('hex');
    if (got !== obj.a) return false;
  }
  return true;
}

// ---------- keygen_from_seed: wallet_privkey(32) -> prf_k ----------
function keygenFromSeedPrfK(walletPrivkey /* Buffer 32 */) {
  const master = sha256(Buffer.concat([Buffer.from('OCTRA_PVAC_MASTER_V1', 'utf8'), walletPrivkey]));
  const sk_seed = sha256(Buffer.concat([Buffer.from('OCTRA_PVAC_SK', 'utf8'), master]));
  // SeedableRng: AesCtr256(key=sk_seed, nonce=0); prf_k = primeros 4 uint64 = primeros 32 bytes del keystream
  const ks = aes256_ctr_keystream(sk_seed, 0n, 32);
  const prf_k = [];
  for (let i = 0; i < 4; i++) prf_k.push(le64(ks, i * 8));
  return prf_k;
}

// ---------- main / self-tests ----------
function nistAesEcbTest() {
  // NIST FIPS-197 known answer: key=000.., plaintext=000.. -> 14f.. ?
  const key = Buffer.alloc(32, 0);
  const pt = Buffer.alloc(16, 0);
  const ecb = crypto.createCipheriv('aes-256-ecb', key, null); ecb.setAutoPadding(false);
  const ct = Buffer.concat([ecb.update(pt), ecb.finalize()]);
  // expected ciphertext for all-zero key/pt (AES-256): 14f9701ae35fe28c440adf4d4ea9c1b5
  return ct.toString('hex') === '14f9701ae35fe28c440adf4d4ea9c1b5';
}

function main() {
  const challengeDir = process.argv[2] || '.';
  const pkPath = require('path').join(challengeDir, 'hfhe-challenge', 'pk.bin');
  const sampleDir = require('path').join(challengeDir, 'hfhe-challenge', 'lpn_samples');
  const pkCompressed = fs.readFileSync(pkPath);
  const pkRaw = decompress(pkCompressed);
  const pk = parsePubkey(pkRaw);
  console.log('pk parse:', { B: pk.B, m_bits: pk.m_bits, n_bits: pk.n_bits, lpn_n: pk.lpn_n, lpn_t: pk.lpn_t, canon_tag: pk.canon_tag.toString(16) });

  if (!nistAesEcbTest()) { console.log('NIST AES-256-ECB test: FAIL'); return; }
  console.log('NIST AES-256-ECB test: PASS');

  const sampleFile = require('path').join(sampleDir, 'ct00_l0_s0_pvac_prf_r_1.jsonl');

  // Self-test: generar 'a' con un prf_k aleatorio usando las MISMAS funciones y verificar que el oráculo coincide.
  const testPrfK = [123456789n, 987654321n, 555n, 424242n];
  const ok = checkPrfK(testPrfK, pk, sampleFile, 1);
  console.log('self-test (mismo prf_k genera y verifica):', ok ? 'PASS' : 'FAIL');

  // Bounded search sobre wallet_privkey débiles (keygen_from_seed).
  // Si el challenge usó keygen_from_seed con clave débil, esto la encontraría.
  const CHECK_ROWS = 4;
  console.log('Iniciando búsqueda acotada keygen_from_seed(wallet_privkey débil)...');
  const t0 = Date.now();
  let tested = 0;
  const SENTINELS = [
    Buffer.alloc(32, 0),
    Buffer.alloc(32, 0xff),
    Buffer.alloc(32, 1),
  ];
  for (const wk of SENTINELS) {
    const prf_k = keygenFromSeedPrfK(wk);
    tested++;
    if (checkPrfK(prf_k, pk, sampleFile, CHECK_ROWS)) {
      console.log('¡MATCH! wallet_privkey(hex)=', wk.toString('hex'));
      return;
    }
  }
  // buscar wallet_privkey = i (32 bytes LE) para i en [0, N)
  const N = parseInt(process.argv[3] || '1000000', 10);
  for (let i = 0; i < N; i++) {
    const wk = Buffer.alloc(32);
    wk.writeUInt32LE(i, 0);
    const prf_k = keygenFromSeedPrfK(wk);
    tested++;
    if (checkPrfK(prf_k, pk, sampleFile, CHECK_ROWS)) {
      console.log('¡MATCH! wallet_privkey(i)=', i, 'hex=', wk.toString('hex'));
      return;
    }
    if ((i & 0x3ffff) === 0) {
      const dt = (Date.now() - t0) / 1000;
      console.log(`  probados ${i} (${tested}) en ${dt.toFixed(1)}s`);
    }
  }
  console.log(`Búsqueda terminada. Probados ${tested} candidatos. Sin match (esperado si el challenge usó keygen aleatorio).`);
}

main();
