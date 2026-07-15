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

function RangeEncoder() {
  const pred = makePredictor();
  const out = [];
  let lo = 0, hi = 0xffffffff;
  function encode_bit(bit) {
    const p = pred.predict();
    const span = (hi - lo) >>> 0;
    const mid = (lo + ((((span >>> 16) * p) >>> 0)) + (((((span & 0xffff) * p) >>> 0) >>> 16)) >>> 0) & 0xffffffff;
    if (bit) hi = mid; else lo = (mid + 1) >>> 0;
    pred.update(bit);
    while (((lo ^ hi) & 0xff000000) === 0) {
      out.push((hi >> 24) & 0xff);
      lo = (lo << 8) & 0xffffffff;
      hi = ((hi << 8) | 255) & 0xffffffff;
    }
  }
  function encode_byte(b) { encode_bit(1); for (let i = 7; i >= 0; i--) encode_bit((b >> i) & 1); }
  function encode_eof() { encode_bit(0); }
  function flush() {
    while (((lo ^ hi) & 0xff000000) === 0) {
      out.push((hi >> 24) & 0xff);
      lo = (lo << 8) & 0xffffffff;
      hi = ((hi << 8) | 255) & 0xffffffff;
    }
    out.push((hi >> 24) & 0xff);
  }
  return { out, encode_byte, encode_eof, flush };
}

function RangeDecoder(data) {
  const pred = makePredictor();
  let pos = 0;
  let lo = 0, hi = 0xffffffff, code = 0;
  for (let i = 0; i < 4; i++) code = ((code << 8) | (pos < data.length ? data[pos++] : 0)) >>> 0;
  function next_byte() { return pos < data.length ? data[pos++] : 0; }
  function decode_bit() {
    const p = pred.predict();
    const span = (hi - lo) >>> 0;
    const mid = (lo + ((((span >>> 16) * p) >>> 0)) + (((((span & 0xffff) * p) >>> 0) >>> 16)) >>> 0) & 0xffffffff;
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
  function decode_byte_or_eof() {
    if (!decode_bit()) return -1;
    let b = 1;
    while (b < 256) b = (b + b + decode_bit());
    return b - 256;
  }
  return { decode_byte_or_eof };
}

// round-trip test
const testBuf = Buffer.from([0x50, 0x56, 0x41, 0x43, 0x03, 0x01, 0x07, 0xff, 0x00, 0x12, 0x34, 0x56, 0x78, 0x9a]);
const enc = RangeEncoder();
for (let i = 0; i < testBuf.length; i++) enc.encode_byte(testBuf[i]);
enc.encode_eof();
enc.flush();
const dec = RangeDecoder(enc.out);
const out = [];
let b;
while ((b = dec.decode_byte_or_eof()) >= 0) out.push(b);
console.log("in :", testBuf.toString("hex"));
console.log("out:", Buffer.from(out).toString("hex"));
console.log("MATCH:", Buffer.from(out).equals(testBuf));
