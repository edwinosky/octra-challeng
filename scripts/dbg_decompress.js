const fs = require("fs");
const src = fs.readFileSync("hfhe-challenge/pk.bin");
console.log("compressed size", src.length, "header", src.slice(0, 8).toString("hex"));
const orig = (src[1] << 24) | (src[2] << 16) | (src[3] << 8) | src[4];
console.log("declared orig size", orig);
console.log("body0", src.slice(5, 40).toString("hex"));

// copiar decompress del script
function makePredictor() {
  const rate_table = new Array(256);
  for (let i = 0; i < 256; i++) rate_table[i] = (32768 / (i + i + 3)) | 0;
  const ctx = new Array(0x10000);
  for (let i = 0; i < 0x10000; i++) {
    const s = i & 255;
    let w = (s & 1) * 2 + (s & 2) + ((s >> 2) & 1) + ((s >> 3) & 1) +
            ((s >> 4) & 1) + ((s >> 5) & 1) + ((s >> 6) & 1) + ((s >> 7) & 1) + 3;
    ctx[i] = (w << 28) | 6;
  }
  let order = new Array(256).fill(0x66);
  let prev = 0;
  function predict() { const s = (prev << 8) | order[prev]; return ctx[s] >>> 16; }
  function update(bit) {
    const s = (prev << 8) | order[prev];
    let cnt = ctx[s] & 255;
    let p = ctx[s] >>> 14;
    if (cnt < 90) {
      ctx[s] = (ctx[s] + 1) & 0xffffffff;
      const prod = ((bit << 18) - p) * rate_table[cnt];
      const add = prod | 0;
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
  if (data[0] !== 0xEC) throw new Error("not packed");
  const orig_sz = (data[1] << 24) | (data[2] << 16) | (data[3] << 8) | data[4];
  let pos = 5; const src_len = data.length;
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
const raw = decompress(src);
console.log("decompressed len", raw.length, "first8", raw.slice(0, 8).toString("hex"));
console.log("first 64", raw.slice(0, 64).toString("hex"));
