/**
 * sign.js - 红果短剧 API 签名协议实现（纯 Node.js，无原生依赖）
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2026 wayhomeGG <156513186+wayhomeGG@users.noreply.github.com>
 * Modified: 2026-12-21
 *
 * 两套签名族：
 *   1. v3（7.1.x / 7.2.x 浏览族）：x-gorgon 8404 + x-helios + x-medusa（v04.06，hash F13 分支 0）
 *      用于目录/搜索等免登录 GET 接口。
 *   2. v5（v04.10.03 播放族，2026-11 起强制）：x-helios(license 646637794) + x-medusa(AesV3 v5,
 *      hash F13 分支 12, 完整设备信封)。用于 /novel/player/video_model/v1/ 取播放模型。
 *
 * 算法来源（GPL-3.0 兼容移植，详见 THIRD-PARTY-NOTICES.md）：
 *   - N3urda/hongguoTV（Signer.kt / AesV3.kt / V5Constants.kt / Argus.kt，GPL-3.0-only）
 *     涵盖 v3 浏览族（x-gorgon 8404 / x-medusa v04.06）与 v5 播放族签名
 *   - woshishiq1/drpys（GPL-3.0）与 tsukiyo-zero/hongguoTV（GPL-3.0）：算法原始还原与协议常量核对
 */
const crypto = require('crypto');
const zlib = require('zlib');

const U32 = 0xffffffff;
const U64 = 0xffffffffffffffffn;

// ---------------------------------------------------------------------------
// 基础工具
// ---------------------------------------------------------------------------
const md5Raw = (buf) => crypto.createHash('md5').update(buf).digest();
const md5HexUpper = (buf) => crypto.createHash('md5').update(buf).digest('hex').toUpperCase();

function rol32(v, n) { n &= 31; return ((v << n) | (v >>> ((32 - n) & 31))) >>> 0; }
function ror32(v, n) { n &= 31; return ((v >>> n) | (v << ((32 - n) & 31))) >>> 0; }
function rol64(x, n) { n &= 63; const b = BigInt(n); return ((x << b) | ((x & U64) >> ((64n - b) & 63n))) & U64; }
function ror64(x, n) { n &= 63; const b = BigInt(n); return (((x & U64) >> b) | (x << ((64n - b) & 63n))) & U64; }
function le32(n) { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0, 0); return b; }
function be32(n) { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0, 0); return b; }
function le64(n) { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n) & U64, 0); return b; }
function u32(n) { return n >>> 0; }
function xorBuf(a, b) { const out = Buffer.alloc(a.length); for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i % b.length]; return out; }
function encodeURIComponentStrict(value) {
  // 与 Python 的 encodeURIComponent 字节级一致：* 不转义、~ 不转义、空格 %20、! ' ( ) 保留
  return encodeURIComponent(String(value)).replace(/%[0-9A-F]{2}/g, (m) => m)
    .replace(/%2A/g, '*').replace(/%21/g, '!').replace(/%27/g, "'").replace(/%28/g, '(').replace(/%29/g, ')');
}
function encodeValues(values) {
  return Object.entries(values).map(([k, v]) => `${encodeURIComponentStrict(k)}=${encodeURIComponentStrict(v)}`).join('&');
}
function base64Std(buf) { return Buffer.from(buf).toString('base64'); }
function randomU32() { return crypto.randomBytes(4).readUInt32BE(0); }
function randomInt(min, maxInclusive) { return min + crypto.randomInt(0, maxInclusive - min + 1); }

// ---------------------------------------------------------------------------
// SM3（国密摘要）
// ---------------------------------------------------------------------------
function sm3(data) {
  const iv = [0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600, 0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E];
  const len = data.length;
  const paddedLen = Math.ceil((len + 9) / 64) * 64;
  const padded = Buffer.alloc(paddedLen);
  data.copy(padded, 0);
  padded[len] = 0x80;
  padded.writeBigUInt64BE(BigInt(len) * 8n, paddedLen - 8);
  let state = iv.slice();
  const words = new Uint32Array(68);
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) words[i] = padded.readUInt32BE(off + i * 4);
    for (let i = 16; i < 68; i++) {
      const x = (words[i - 16] ^ words[i - 9] ^ rol32(words[i - 3], 15)) >>> 0;
      words[i] = (x ^ rol32(x, 15) ^ rol32(x, 23) ^ rol32(words[i - 13], 7) ^ words[i - 6]) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = state;
    for (let i = 0; i < 64; i++) {
      const a12 = rol32(a, 12);
      const tJ = i < 16 ? 0x79CC4519 : 0x7A879D8A;
      const s1 = rol32((a12 + e + rol32(tJ, i)) >>> 0, 7);
      const s2 = (s1 ^ a12) >>> 0;
      const ff = i < 16 ? (a ^ b ^ c) >>> 0 : ((a & b) | (a & c) | (b & c)) >>> 0;
      const gg = i < 16 ? (e ^ f ^ g) >>> 0 : ((e & f) | (~e & g)) >>> 0;
      const t1 = (ff + d + s2 + (words[i] ^ words[i + 4])) >>> 0;
      const t2 = (gg + h + s1 + words[i]) >>> 0;
      d = c; c = rol32(b, 9); b = a; a = t1;
      h = g; g = rol32(f, 19); f = e;
      e = (t2 ^ rol32(t2, 9) ^ rol32(t2, 17)) >>> 0;
    }
    state = [a, b, c, d, e, f, g, h].map((v, i) => (state[i] ^ v) >>> 0);
  }
  const out = Buffer.alloc(32);
  state.forEach((v, i) => out.writeUInt32BE(v >>> 0, i * 4));
  return out;
}

// ---------------------------------------------------------------------------
// x-Gorgon 8404（v3 请求用）
// ---------------------------------------------------------------------------
function reverseBits8(value) {
  let result = 0;
  for (let i = 0; i < 8; i++) { result = ((result << 1) | (value & 1)) & 0xff; value >>= 1; }
  return result;
}
function xGorgon(queryBuf, bodyBuf, ts, rnd) {
  const q = Buffer.isBuffer(queryBuf) ? queryBuf : Buffer.from(String(queryBuf));
  const input = Buffer.alloc(20);
  md5Raw(q).copy(input, 0, 0, 4);
  if (bodyBuf && bodyBuf.length > 0) md5Raw(bodyBuf).copy(input, 4, 0, 4);
  le32(67503104).copy(input, 12);
  be32(ts).copy(input, 16);
  const key = [0x4a, 0x40, 0x16, (rnd >>> 8) & 0xff, 0x47, 0x6c, 0x01, rnd & 0xff];
  const s = new Uint8Array(256);
  for (let i = 0; i < 256; i++) s[i] = i;
  let j = 0;
  for (let i = 0; i < 256; i++) { j = (j + s[i] + key[i % 8]) & 0xff; s[i] = s[j]; }
  const out = Buffer.alloc(20);
  j = 0;
  for (let n = 0; n < 20; n++) {
    const i = n + 1;
    j += s[i];
    const y = s[j & 0xff];
    s[i] = y;
    out[n] = input[n] ^ s[(y + y) & 0xff];
  }
  for (let i = 0; i < out.length; i++) {
    let value = ((out[i] >>> 4) | (out[i] << 4)) & 0xff;
    const next = i + 1 < out.length ? out[i + 1] : out[0];
    const reversed = reverseBits8((next ^ value) & 0xff);
    out[i] = (~(reversed ^ 20)) & 0xff;
  }
  return Buffer.concat([Buffer.from([0x84, 0x04, rnd & 0xff, (rnd >>> 8) & 0xff, 0x40, 0x01]), out]).toString('hex');
}

// ---------------------------------------------------------------------------
// x-Ladon / x-Argus（v3）
// ---------------------------------------------------------------------------
function xLadon(ts) { return base64Std(be32(ts)); }
function xArgus(ts) { return base64Std(le32(ts)); }

// ---------------------------------------------------------------------------
// x-Helios（v3: license 1588093228 / v5: license 646637794）
// ---------------------------------------------------------------------------
function xHelios(ts, license) {
  const rnd = randomU32();
  const asciiHex = Buffer.from(crypto.createHash('md5').update(Buffer.concat([le32(rnd), Buffer.from('8662')])).digest('hex'), 'ascii');
  const words = [];
  for (let i = 0; i < 4; i++) words.push(asciiHex.readBigUInt64LE(i * 8));
  const table = [words[0]];
  let b0 = words.shift();
  let b8 = words.shift();
  for (let i = 0; i < 34; i++) {
    let x8 = ((ror64(b8, 8) + b0) & U64) ^ BigInt(i);
    words.push(x8);
    x8 = x8 ^ ror64(b0, 61);
    table.push(x8);
    b0 = x8;
    b8 = words.shift();
  }
  const text = Buffer.from(`${ts}-${license}-8662`, 'ascii');
  const padding = 16 - (text.length % 16);
  const data = Buffer.concat([text, Buffer.alloc(padding, padding)]);
  let output = le32(rnd);
  for (let at = 0; at < data.length; at += 16) {
    let a = data.readBigUInt64LE(at);
    let b = data.readBigUInt64LE(at + 8);
    for (let i = 0; i < 34; i++) {
      b = table[i] ^ ((a + ror64(b, 8)) & U64);
      a = b ^ ror64(a, 61);
    }
    output = Buffer.concat([output, le64(a), le64(b)]);
  }
  return base64Std(output);
}

// ---------------------------------------------------------------------------
// hash F13（v3：分支 0/2；v5：分支 12）
// ---------------------------------------------------------------------------
function getIv(initial, data) {
  let value = initial >>> 0;
  for (let i = 0; i < data.length; i++) {
    const b = data[i];
    if ((i & 1) === 0) value = ((value >>> 4) ^ value ^ (value << 6) ^ b) >>> 0;
    else value = (~((value >>> 7) ^ value ^ (b | (value << 12)))) >>> 0;
  }
  return value;
}
function f13Iv(queryHash, bodyMd5, ts) {
  return getIv(getIv(getIv(0x20230928, queryHash), bodyMd5), le32(ts));
}
function sumMd5(data) {
  let check = 0x20220420;
  for (let i = 0; i < 12; i++) {
    const byte = i < data.length ? data[i] : 0;
    const temp = ((i & 1) === 0 ? (check >>> 3) : (check >>> 5)) ^ check;
    if ((i & 1) === 0) check = (byte ^ (check << 7)) >>> 0;
    else check = (~(byte | (check << 11))) >>> 0;
    check = (check ^ temp) >>> 0;
  }
  return ((check | 4) ^ 0x1000000) >>> 0;
}

const BRANCH2_SV = [
  0xa7aefe20, 0x7149f1d6, 0x47e4ca07, 0xe9b58f67, 0x93b924de, 0xc614d0f5, 0x38afe0ef, 0xb2bbad73,
  0xe24444c3, 0x9d3aec9b, 0xdf7b37e4, 0xd8b16d40, 0xf8ac31b8, 0x76b9a90b, 0x31d833ee, 0x953fce64,
  0x353595a4, 0x4609c13b, 0x36925008, 0x8c6d0925, 0x5df5c177, 0x1cfbf52b, 0x8a4fa7f0, 0x114ca35e,
  0x8193f984, 0x7a7a8733, 0x316ab4d5, 0x3c20cfc9, 0xa6d84453, 0x3a18500c, 0x798ec47a, 0x97a76b28,
  0x66c4ff96, 0x51716443, 0x0dd2fc3b, 0xb5696da7, 0xbbeb3ac5, 0x5c53d204, 0xd32608ce, 0x7279b9ec,
  0xf4188ecf, 0xf7d793db, 0x332cc491, 0xab76ae15, 0x9bebe727, 0x18a01384, 0x5be9f8a7, 0x5f90a754,
  0x39b663c0, 0x36673c83, 0x7c92f514, 0x9d7d94d7, 0xe2e8d9aa, 0x5f7e9ea9, 0x7abd4551, 0x569e05da,
  0x40a25632, 0x3df5a9a5, 0xbab37d80, 0x454286dc, 0x3f5d4e78, 0x03d7b75d, 0xb1fe4af7, 0xa5ab26a3,
];
const BRANCH2_ORDERS = Buffer.from(
  '0f0704000908030a060b050d0e010c020f05080c0009020103070e060b0a0d04060500070c' +
  '000a04080f010b0d09020e060b02050403080101070a000d0c090e0d070e0f0b0208030c' +
  '0509010004060a0d0902060f0b0a040807000c0503010e0c090f07060f030e020d0405010b' +
  '0a000c050a090e0802040407030f01060b000b0f0408020a0700090d06010e03050c0b060a' +
  '0508020c03070f0e090d0001040906080f050800040a0b030d01020c0e090d0c0604070a03' +
  '030f00080105020e01000d0f090a0b0e0402080703060c0501080a0c0f0905060b00030402' +
  '0e070d04080f000c0f0e0d0a01060207090503040205080d0b0a0606000e0f070c09030a08' +
  '040f000b01060d0c0709030e05020a070b050f00020e0108030d0c0609040d070f08050f06' +
  '040b0a0e0c090002030d0c020704010b0e0e08060f09050003', 'hex');

function md5V3Step(kind, a, b, c, d, m, shift, constant) {
  let f;
  if (kind === 0) f = (b & c) | (~b & d);
  else if (kind === 1) f = (b & d) | (c & ~d);
  else if (kind === 2) f = b ^ c ^ d;
  else f = c ^ (b | ~d);
  return (b + rol32((a + (f >>> 0) + m + constant) >>> 0, shift)) >>> 0;
}
function md5SumV3(message, countV2, orders, countV1) {
  const sv = BRANCH2_SV.map((v) => ror32(v, countV1));
  const start = [ror32(0x79e0f2fb, countV2), ror32(0xc8b52570, countV2), ror32(0xebc2f8cd, countV2), ror32(0x7c104d93, countV2)];
  const endCount = (countV2 + 6) & 0xff;
  const end = [ror32(0x19be4866, endCount), ror32(0xe85986b4, endCount), ror32(0xe19b326e, endCount), ror32(0x71d1d7d4, endCount)];
  const m = [];
  for (let i = 0; i < 16; i++) m.push(message.readUInt32LE(i * 4));
  let [a, b, c, d] = start;
  const run = (kind, shifts, offset) => {
    for (let i = 0; i < 16; i++) {
      const phase = i & 3;
      const word = m[orders[offset + i]];
      if (phase === 0) a = md5V3Step(kind, a, b, c, d, word, shifts[i], sv[offset + i]);
      else if (phase === 1) d = md5V3Step(kind, d, a, b, c, word, shifts[i], sv[offset + i]);
      else if (phase === 2) c = md5V3Step(kind, c, d, a, b, word, shifts[i], sv[offset + i]);
      else b = md5V3Step(kind, b, c, d, a, word, shifts[i], sv[offset + i]);
    }
  };
  run(0, [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22], 0);
  run(1, [5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20], 16);
  run(2, [4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23], 32);
  run(3, [6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21], 48);
  const ret = Buffer.alloc(16);
  [a, b, c, d].forEach((x, i) => ret.writeUInt32LE(((start[i] + x) ^ end[i]) >>> 0, i * 4));
  return Buffer.concat([ret, le32(sumMd5(ret))]);
}

const BRANCH0_TT = [
  0xebb64faf, 0x07aadcc2, 0xcf3187bf, 0xe01138ff, 0x6d0bfcff, 0x5a30a3be, 0xb41ad638, 0x34180eb8,
  0xf233eb6f, 0xb1a584cc, 0xccc30dc7, 0x47d1db51, 0xd55653de, 0x70a84fa1, 0x57473c12, 0xf76f0288,
  0x2c077f0a, 0xda0dcad0, 0xfbb86f6c, 0xfdc4cf00, 0x688a020d, 0xe676c6a6, 0x8cd6338b, 0x1a3c8d0e,
  0xcce8b06b, 0x6ad0ed0b, 0xa0522717, 0xdc71ac83, 0x2285db71, 0xd5b4dda6, 0x736f8650, 0x6560306c,
  0x617ce2a6, 0xe423417e, 0x0a40e143, 0x544e4032, 0x88dffb2a, 0x716c1ae0, 0x4c467a88, 0x05b23bb3,
  0xe1d0b866, 0xbaa3dcb8, 0xae3374d3, 0xc3381a50, 0x1702f75b, 0xfe6da368, 0xf0b4cf48, 0x4e0ffbb8,
  0x72aad10d, 0x26c53a3d, 0xf2bce0f6, 0xb4557581, 0x4a257fdd, 0x8c3182a2, 0xab0b3b86, 0x3d5dfb14,
  0x4f103634, 0xd37b52d7, 0x444eff16, 0xeb0a33d1, 0x6ca86f6e, 0x00284ba7, 0x08387cfa, 0x5fb37586,
];
const BRANCH0_IV1 = [0xc4a78580, 0xb3c0fd39, 0xc58c5686, 0xc9aa3ba7, 0xf5a7adf2, 0x963c2ed1];
const BRANCH0_CHOSEN = [
  [101, 5, 7, 6, 3, 2, 1, 0, 5, 4, 3],
  [96, 0, 6, 7, 5, 3, 2, 1, 5, 4, 4],
  [96, 7, 6, 2, 1, 4, 0, 5, 4, 3, 5],
  [99, 3, 6, 2, 4, 5, 1, 0, 0, 7, 6],
  [96, 0, 5, 6, 7, 3, 1, 2, 5, 4, 4],
  [100, 2, 0, 3, 5, 4, 6, 7, 2, 1, 5],
];
const BRANCH0_INIT = [0x7aba4fc8, 0x67166507, 0x6403fa00, 0x340f512f, 984304912, 3005047866, 2874125293, 2152413264];

function branch0F13(iv, ivV0, querySm3, bodyMd5, tsBytes, khronos) {
  const ivV1 = BRANCH0_IV1[ivV0];
  const countV1 = (ivV1 + khronos + 1) & 0xff;
  const countV2 = (ivV1 + khronos) >>> 0;
  const tt = BRANCH0_TT.map((v) => ror32(v, countV1));
  const n0 = (countV2 + 2) & 7;
  const pad = Buffer.from([0xfa, 0x45, 0x61, 0xd7].map((v) => ((v | (v << 8)) >>> n0) & 0xff));
  const data = Buffer.concat([querySm3, bodyMd5, tsBytes, pad, Buffer.from('00000000000001a0', 'hex')]);
  const di = [];
  for (let i = 0; i < data.length; i += 4) di.push(data.readUInt32BE(i));
  let di0 = di[0];
  for (let i = 0; i < 112; i++) {
    const di1 = di[i + 1], di14 = di[i + 14];
    const r1 = (rol32(di1, 14) ^ rol32(di1, 25) ^ (di1 >>> 3)) >>> 0;
    const r2 = (rol32(di14, 13) ^ rol32(di14, 15) ^ (di14 >>> 10)) >>> 0;
    di.push((di0 + di[i + 9] + r1 + r2) >>> 0);
    di0 = di1;
  }
  const init = BRANCH0_INIT.map((v) => ror32(v, countV2 & 31));
  const chosen = BRANCH0_CHOSEN[ivV0];
  const d = init.slice();
  for (let i = 0; i < chosen[0]; i++) {
    const base = (ivV1 + i) >>> 0;
    const n0v = di[base & 127];
    const n1 = (((d[chosen[3]] ^ d[chosen[4]]) & d[chosen[1]]) ^ d[chosen[3]]) >>> 0;
    const n2 = (rol32(d[chosen[1]], 26) ^ rol32(d[chosen[1]], 21) ^ rol32(d[chosen[1]], 7)) >>> 0;
    const n4 = (n0v + n1 + n2 + tt[base & 63] + d[chosen[5]]) >>> 0;
    const n5 = (rol32(d[chosen[2]], 30) ^ rol32(d[chosen[2]], 19) ^ rol32(d[chosen[2]], 10)) >>> 0;
    const n6 = ((d[chosen[2]] & d[chosen[6]]) | ((d[chosen[2]] | d[chosen[6]]) & d[chosen[7]])) >>> 0;
    const n7 = (n5 + n6) >>> 0;
    const old = d[chosen[9]];
    const last = d.pop();
    d.unshift(last);
    d[chosen[10]] = (n7 + n4) >>> 0;
    d[chosen[8]] = (old + n4) >>> 0;
  }
  const ret = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) ret.writeUInt32BE((d[i] + init[i]) >>> 0, i * 4);
  const folded = Buffer.alloc(16);
  for (let i = 0; i < 16; i++) folded[i] = ret[i] ^ ret[16 + i];
  return Buffer.concat([folded, le32(sumMd5(folded))]);
}

function branch2F13(iv, querySm3, bodyMd5, tsBytes, khronos) {
  const v = (iv & 13) * 86;
  const ivV0 = ((v >>> 15) & 0xff) + ((v >>> 8) & 0xff);
  const n1 = [0x8980f29b, 0xeb549c7f, 0xb08726db, 0xd40cb5e6, 0xe8f559e4][ivV0];
  const countV1 = (n1 + khronos + 1) & 0xff;
  const countV2 = (n1 + khronos) >>> 0;
  const shift = (countV2 + 5) & 7;
  const seed = [0x84, 0x96, 0x77, 0x9d, 0xd4, 0x15, 0x0b, 0xf8];
  const pad = Buffer.from(seed.map((val) => (((val | (val << 8)) >>> shift) & 0xff)));
  const inputData = Buffer.concat([querySm3, bodyMd5, tsBytes, pad, Buffer.from('a0010000', 'hex')]);
  return md5SumV3(inputData, countV2, BRANCH2_ORDERS.subarray(ivV0 << 6, (ivV0 + 1) << 6), countV1);
}

function branchOfV3(queryBuf, bodyBuf, khronos) {
  const bodyMd5 = bodyBuf && bodyBuf.length ? md5Raw(bodyBuf) : Buffer.alloc(16);
  const q = sm3(queryBuf);
  const iv = f13Iv(q, bodyMd5, khronos);
  const low = iv & 15;
  return low - (((low * 171) >> 9) * 3);
}
function hashF13V3(querySm3, bodyMd5, tsBytes, khronos) {
  const iv = f13Iv(querySm3, bodyMd5, khronos);
  const low = iv & 15;
  const ivV0 = (low * 171) >> 9;
  const branch = low - ivV0 * 3;
  if (branch === 2) return branch2F13(iv, querySm3, bodyMd5, tsBytes, khronos);
  if (branch !== 0) return Buffer.concat([querySm3.subarray(0, 16), bodyMd5, le32(sumMd5(Buffer.concat([querySm3, bodyMd5])))]);
  return branch0F13(iv, ivV0, querySm3, bodyMd5, tsBytes, khronos);
}

// ---------------------------------------------------------------------------
// v5 hash F13（分支 12，96 轮）
// ---------------------------------------------------------------------------
function hashF13V5(querySm3, bodyMd5, ts) {
  const iv = f13Iv(querySm3, bodyMd5, ts);
  const low = iv & 15;
  if (low !== 12) throw new Error('v5 hash F13 branch != 12');
  const ivV1 = 0x9d4a97c2;
  const count = (ivV1 + ts) >>> 0;
  const tt = BRANCH0_TT.map((v) => ror32(v, (count + 1) & 255));
  const shift = (count + 2) & 7;
  const pad = Buffer.from([0xfa, 0x45, 0x61, 0xd7].map((v) => ((v | (v << 8)) >>> shift) & 0xff));
  const data = Buffer.concat([querySm3, bodyMd5, le32(ts), pad, Buffer.from('00000000000001a0', 'hex')]);
  const di = [];
  for (let i = 0; i < data.length; i += 4) di.push(data.readUInt32BE(i));
  for (let i = 0; i < 112; i++) {
    const x = di[i + 1], y = di[i + 14];
    di.push((di[i] + di[i + 9] + (rol32(x, 14) ^ rol32(x, 25) ^ (x >>> 3)) + (rol32(y, 13) ^ rol32(y, 15) ^ (y >>> 10))) >>> 0);
  }
  const initial = [0x7aba4fc8, 0x67166507, 0x6403fa00, 0x340f512f, 984304912, 3005047866, 2874125293, 2152413264]
    .map((v) => ror32(v, count));
  const chosen = [96, 1, 3, 4, 0, 6, 5, 2, 0, 7, 7];
  const d = initial.slice();
  for (let i = 0; i < chosen[0]; i++) {
    const base = (ivV1 + i) >>> 0;
    const n1 = (((d[chosen[3]] ^ d[chosen[4]]) & d[chosen[1]]) ^ d[chosen[3]]) >>> 0;
    const n2 = (rol32(d[chosen[1]], 26) ^ rol32(d[chosen[1]], 21) ^ rol32(d[chosen[1]], 7)) >>> 0;
    const n4 = (di[base & 127] + n1 + n2 + tt[base & 63] + d[chosen[5]]) >>> 0;
    const n5 = (rol32(d[chosen[2]], 30) ^ rol32(d[chosen[2]], 19) ^ rol32(d[chosen[2]], 10)) >>> 0;
    const n6 = ((d[chosen[2]] & d[chosen[6]]) | ((d[chosen[2]] | d[chosen[6]]) & d[chosen[7]])) >>> 0;
    const old = d[chosen[9]];
    const last = d.pop();
    d.unshift(last);
    d[chosen[10]] = (n5 + n6 + n4) >>> 0;
    d[chosen[8]] = (old + n4) >>> 0;
  }
  const ret = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) ret.writeUInt32BE((d[i] + initial[i]) >>> 0, i * 4);
  const folded = Buffer.alloc(16);
  for (let i = 0; i < 16; i++) folded[i] = ret[i] ^ ret[16 + i];
  return Buffer.concat([folded, le32(sumMd5(folded) | 0x20)]);
}

function branchV5(queryStr, bodyBuf, ts) {
  const q = sm3(Buffer.from(queryStr));
  const b = bodyBuf && bodyBuf.length ? md5Raw(bodyBuf) : Buffer.alloc(16);
  return f13Iv(q, b, ts) & 15;
}

// ---------------------------------------------------------------------------
// AesV3（v3 与 v5 两种参数集）
// ---------------------------------------------------------------------------
const SBOX_V5 = Buffer.from(
  '53290fe9e51f316f90f74a7e034d367784ab49237cd0135cdc632c322fd3be0e2624a417ecd9151a7ff64f60730a87f9445ec6ada2f865d22b696c4188f24c0d' +
  'f37b75510b939f6bc2fe6883e68bc8c722181ba0bdb08c9871b50c9a16b46eea8eed20ba4b8a14e0fcf1468dbbef05a93e5a9d7dcf06898635c1fd99f5de287a' +
  '80c594daaab19b6279fbd75070cb52eb2555c456e39e7839853874e2f0013ac0b64742d8ca10e4b79c955de8b843ce4ed464a6a72ed508091c92e7b3eedd1e1d' +
  'd12afac321618fa3d65f9167c982f43d66a53c6a1997585b346dbf9672ff37cdbc073b2dae11453304df00815476b2a13fccdb30b957a8acafe1274002485912' +
  '38922563e36406d37a24100b7902a028044e218453c2a399199c9d13dc40c55ba67e502273850ebdc1a2e2188b8f2d9e3cb909b8c46a2a9f4a6dd93007eafa65' +
  'b7b3a881aa908cc74f0ad76bbbb58617c37012ca05a469fd44e62eecf1e4272ce860c0ae5eadf99b20d8f0234174006f3f110d7657d01645d4eff8f71471cbfe' +
  '1cb2f52648727bf3c9de55153e031b4d61757db63dbf7782eeafe9018a8891362fb14759ac32bab03b349aeb5a377c5156be4c8dfbe13a684bda39cf836697c8' +
  '94545fe0f2491acea9fc6252f4ff1e0fe72bd2df6e67a7f635e5bcc6d1a5dd951d89960887a18eb40c785cdb1f80ed42299333ab98cdd67f316cd54346585dcc' +
  'd759fb722789b08807cc0fda293f7e5e1819bb0353517020b31d3d00374952bea2c421e862040a9ec892a05b266b7a0d0cc316f483b81af39715657ffe32ad8d' +
  'e0c13077646035236ee5363e5f900e9a7cf850a81cd9960b6df73317226f99eaa6fff15cec34acb98246639b918ab2851466a7cdfc4ad1b52c2ae95a58d3734e' +
  '47ddd5b7560193f644ef9c408b7dee39b4d6aabf4de761e3252d4c7ba3843187745d55e6a5db05d42b45caed43c0c5d0b64bfa9d94a4a9d8f2f0e1a108dcfd28' +
  '8fd2bc1fc7bd675412138169cb09249875ba3b68cfb11180afae104fc9789571c6dfce02413886796ae21e3c488cc21b9f423a066c2eabf98e2fdeeb5776e4f5' +
  'd09a515ba58cbbab3e37b09fd4f6d9244df80512e84cd7956be301cf64f1429d58577cc241f3a2c655144f81aaf95a4e108da894b38970561ae9002619fbbac9' +
  '1fa922ed202bfc62cb08e0de2a7f3631435f8b47c8a3c563b4db4071ce74c46da6fa696a9e282d1e825d663b93bfd56c48dce1884bb10fccea063929f746443f' +
  'd830a4232e53da21a1f2d1bdfebc3a02c10a1b8ad31d04fd616590d272ac737e98eb33af60528716bee78ec0ee8699031177277d9cff32542c67caf5f4459168' +
  '1335ae0e178f3409a7803db83892dde5b9b7f0c750e24aef077badd678a09b850b84ec1597e4963cb5e675df1c0d6fb618496ecd76c35c798325590c2fb27a5e', 'hex');

const SBOX_V3 = Buffer.from(
  '+n0Ia5xZs0sEXznQOEqRmQBnpiCf9U2Ccybu3xhmgzOAAxn72f6uqqmwUsYL83klTni0NqxdGieeiNu9PGPsSRXBMB/cuFbU' +
  'bM3KCUPINaPvHvSW0vwOcnuUhNHqRVpiAj/TEoE0K91+5ijypUYTATsh9mE3KSoN7Yyvv51cuyR2D3XkU4nhmI2xmmVwT1RM' +
  'WKtub4sjxAcRDLrPoKSO2AU9FLLadMPX577Wf95IFj6FkKFVt3dCIsmGUC4X+WQxLJvxbRxEaOPpqJOXyzJX6+Vxaq3AzMfF' +
  '/WAdoi1Hp+JRaV56zgpBtpWP97mH4DoGEIq1+FvV8LyS/3wvwugbQOwb2r26mJEMsiuDQTRn+wrYdrVGBVlhI3WQhyrjUBVM' +
  'rLF5667llUcEaPCGPVGLD8qO5LlO8hKCvA7V9+8oJc9bXelqVQLhM76T5/WtnT45JKji+hdX0HoNCDDWuKON/QeaxB5uImSX' +
  '0h2wv0VmP2zd2yeApxHcpsVS+MC2yFwAc2B7oBkTqsk1SEvTpM2fmfMQREBUfin0Bh+iq6EvPPavhWI2IX9e3yAas7Tm/3KE' +
  'j2UmlFp36kN4x0rMLBRrxuh0U/zUHM4xcAMYjJY4MonxOl/X+alpt2M3WMI7w3HLnpIBigtNiJu7T21v4P6lSd5WFgntnMEt' +
  '7oF92XzRLkJbTcGmXepE/UVOG6E/0YnhfS+q26utWcuxzpooyeD2cDlK1/8w9d28VzsRjbLuALbmGlp8+d7EzS6Au7lMpZ+E' +
  'CMZvQmzwJ+eLOpxR+2chdUExp8ogQyq3v9l68rX4jCwjg0+PYKAEEzcU4wHFY2ZcdIHfWL1okD3SszT0GZMyKdZJrg1L2Aee' +
  'rB4tC0C4crp2EHGo5FYdSP7lwkeR2ocmnR+Ia8CYviUJlzOjhRZef9xuVOn3qcjow3fQgivsAmKKkg4+sA8F8/GWeDiGNhg8' +
  'JM8KtFPMYWWkx5TVFX5t73kiNRJqjlIGVXtGZFCV4gzt0xcDopuZ6xz8r9Rzafpf9ywev8jh8592gHFIqpStZPuJxmDDMrNN' +
  '0uBE3V+oscdoIzTJbRJ/t+sVvqnReJOgDJKk10fjisJwqyZBmnmn2BSFj8BvVtCMEbkuPOKdzw7eA11GPs04Qw8zWtkaZWwi' +
  'O/wwpojqN6K0jY5RnNZA7vn4hPSul+nKCkVnVwQvg1zVxcSCtqORmB9KrJaBbssbCQivGJVJfVTt+hYxOtq4ZvWl8f4QAQZ0' +
  'zGPffCgl9s6yT4vlvIdpu4YhBwA25wtQWZsc6GJYGWHyvSdeuh3mmUI9DSq13Fsp8C1MU3tqc04/df9LoTUXVXI5INOw/e8C' +
  '7Hd+5CvbkMEFnnrUUmskEw==', 'base64');

class AesV3V5 {
  constructor(key, ts) {
    const word = ts & 3;
    this.box = SBOX_V5.subarray(word * 256, word * 256 + 256);
    this.con = [[2, 0, 3, 1], [1, 3, 2, 0], [3, 2, 1, 0], [2, 3, 1, 0]][word];
    this.order = [
      [0, 9, 14, 15, 4, 13, 2, 7, 8, 1, 6, 3, 12, 5, 10, 11],
      [0, 9, 14, 11, 4, 13, 2, 3, 8, 1, 6, 15, 12, 5, 10, 7],
      [0, 9, 14, 3, 4, 13, 2, 15, 8, 1, 6, 11, 12, 5, 10, 7],
      [0, 9, 14, 15, 4, 13, 2, 3, 8, 1, 6, 11, 12, 5, 10, 7],
    ][word];
    const initial = [0xbbb5de72, 0xd4638d5b, 0x92a5f73b, 0x89f8a1c9][word];
    this.initial = initial;
    const initBytes = Buffer.concat([le32(initial), le32(initial), le32(initial), le32(initial)]);
    const expanded = Buffer.alloc(48);
    for (let i = 0; i < 16; i++) expanded[i] = initBytes[i] ^ key[i % key.length];
    let rounds = 8;
    for (let i = 4; i < 12; i++) {
      const at = 4 * (i - 1);
      let a = expanded[at], b = expanded[at + 1], c = expanded[at + 2], d = expanded[at + 3];
      if ((i & 3) === 0) {
        const t = ((initial >>> (rounds & 24)) ^ this.box[b]) & 255;
        b = this.box[c]; c = this.box[d]; d = this.box[a]; a = t;
      }
      rounds += 2;
      expanded[at + 4] = a ^ expanded[at - 12];
      expanded[at + 5] = b ^ expanded[at - 11];
      expanded[at + 6] = c ^ expanded[at - 10];
      expanded[at + 7] = d ^ expanded[at - 9];
    }
    this.keys = [];
    for (let i = 0; i < 12; i++) this.keys.push(Array.from(expanded.subarray(i * 4, i * 4 + 4)));
  }
  _block(value) {
    const box = this.box, con = this.con, order = this.order, keys = this.keys;
    const rows = [[0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0]];
    for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) rows[i][j] = value[i * 4 + j];
    const addCon = (offset) => {
      for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) rows[i][j] ^= keys[offset + i][con[j]];
    };
    addCon(0);
    for (let rnd = 1; rnd <= 2; rnd++) {
      for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) rows[i][j] = box[rows[i][j]];
      const before = rows.map((r) => r.slice());
      for (let i = 0; i < 4; i++) rows[i] = before[con[i]].slice();
      const flat = [];
      for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) flat.push(rows[i][j]);
      for (let i = 0; i < 16; i++) rows[i >> 2][i & 3] = flat[order[i]];
      if (rnd === 1) {
        for (let i = 0; i < 4; i++) {
          const old = rows[i].slice();
          rows[i] = [old[con[0]], old[con[1]], old[con[2]], old[con[3]]];
        }
        const xt = (x) => ((x << 1) ^ ((x & 128) ? 0x1b : 0)) & 255;
        for (let i = 0; i < 4; i++) {
          const t = rows[0][i] ^ rows[1][i] ^ rows[2][i] ^ rows[3][i];
          const u = rows[0][i];
          rows[0][i] = rows[0][i] ^ t ^ xt(rows[0][i] ^ rows[1][i]);
          rows[1][i] = rows[1][i] ^ t ^ xt(rows[1][i] ^ rows[2][i]);
          rows[2][i] = rows[2][i] ^ t ^ xt(rows[2][i] ^ rows[3][i]);
          rows[3][i] = rows[3][i] ^ t ^ xt(rows[3][i] ^ u);
        }
      }
      addCon(rnd * 4);
    }
    for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) rows[i][j] ^= keys[4 + i][j];
    const out = Buffer.alloc(16);
    let p = 0;
    for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) out[p++] = rows[i][j] & 255;
    return out;
  }
  encrypt(source, iv) {
    const plaintext = Buffer.alloc(32);
    const wire = [6, 5, 3, 4, 2, 7, 1, 0];
    const compact = [1, 7, 3, 6, 2, 0, 4, 5];
    for (let i = 0; i < 31; i++) {
      for (let j = 0; j < 8; j++) plaintext[i] |= (((source[i * 8 + j] >>> wire[j]) & 1) << compact[j]);
    }
    plaintext[31] = 1;
    const first = this._block(Buffer.from(plaintext.subarray(0, 16).map((b, i) => b ^ iv[i])));
    const p2 = Buffer.from(plaintext.subarray(16, 32).map((b, i) => b ^ first[i]));
    const key = Buffer.concat([first, this._block(p2)]);
    const out = Buffer.from(source);
    for (let i = 0; i < 31; i++) {
      for (let j = 0; j < 8; j++) {
        const at = i * 8 + j;
        const bit = ((key[i] >>> compact[j]) & 1) << wire[j];
        out[at] = (out[at] & ~(1 << wire[j]) & 255) | bit;
      }
    }
    return Buffer.concat([Buffer.from([key[31]]), out]);
  }
}

class AesV3V3 {
  constructor(key, ts) {
    const ws = ts & 3;
    this.box = SBOX_V3.subarray(ws * 256, ws * 256 + 256);
    this.con = [[1, 0, 2, 3], [1, 3, 0, 2], [0, 1, 3, 2], [1, 0, 2, 3]][ws];
    this.con2 = [[1, 0, 2, 3], [2, 0, 3, 1], [0, 1, 3, 2], [1, 0, 2, 3]][ws];
    this.order = [
      [0, 9, 14, 11, 4, 13, 2, 7, 8, 1, 6, 15, 12, 5, 10, 3],
      [0, 9, 14, 15, 4, 13, 2, 7, 8, 1, 6, 3, 12, 5, 10, 11],
      [0, 9, 14, 7, 4, 13, 2, 11, 8, 1, 6, 3, 12, 5, 10, 15],
      [0, 9, 14, 11, 4, 13, 2, 7, 8, 1, 6, 15, 12, 5, 10, 3],
    ][ws];
    const init = [0xca025ddc, 0x823dc546, 0xc9420583, 0xc298225f][ws];
    const initial = Buffer.concat([le32(init), le32(init), le32(init), le32(init)]);
    const expanded = Buffer.alloc(48);
    for (let i = 0; i < 16; i++) expanded[i] = initial[i] ^ key[i % key.length];
    let rounds = 8;
    for (let i = 4; i < 12; i++) {
      const at = 4 * (i - 1);
      let a = expanded[at], b = expanded[at + 1], c = expanded[at + 2], d = expanded[at + 3];
      if ((i & 3) === 0) {
        const t = (((init >>> (rounds & 24)) ^ this.box[b]) & 255);
        b = this.box[c]; c = this.box[d]; d = this.box[a]; a = t;
      }
      rounds += 2;
      expanded[at + 4] = a ^ expanded[at - 12];
      expanded[at + 5] = b ^ expanded[at - 11];
      expanded[at + 6] = c ^ expanded[at - 10];
      expanded[at + 7] = d ^ expanded[at - 9];
    }
    this.keys = [];
    for (let i = 0; i < 12; i++) this.keys.push(Array.from(expanded.subarray(i * 4, i * 4 + 4)));
  }
  _rows(data) { return [Array.from(data.subarray(0, 4)), Array.from(data.subarray(4, 8)), Array.from(data.subarray(8, 12)), Array.from(data.subarray(12, 16))]; }
  _flat(rows) { const out = Buffer.alloc(16); let p = 0; for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) out[p++] = rows[i][j] & 255; return out; }
  _add(rows, key) { for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) rows[i][j] ^= key[i][j]; }
  _addCon(rows, keys) { for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) rows[i][j] ^= keys[i][this.con2[j]]; }
  _sub(rows) {
    for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) rows[i][j] = this.box[rows[i][j]];
    const old = rows.map((r) => r.slice());
    for (let i = 0; i < 4; i++) rows[i] = [old[this.con2[i]][0], old[this.con2[i]][1], old[this.con2[i]][2], old[this.con2[i]][3]];
  }
  _shift(rows) {
    const b = this._flat(rows);
    for (let i = 0; i < 16; i++) rows[i >> 2][i & 3] = b[this.order[i]];
  }
  _shiftCon(rows) {
    const old = rows.map((r) => r.slice());
    for (let i = 0; i < 4; i++) rows[i] = [old[i][this.con2[0]], old[i][this.con2[1]], old[i][this.con2[2]], old[i][this.con2[3]]];
  }
  _mix(rows) {
    const xt = (x) => (((x << 1) ^ ((x & 128) ? 0x1b : 0)) & 255);
    for (let i = 0; i < 4; i++) {
      const t = rows[0][i] ^ rows[1][i] ^ rows[2][i] ^ rows[3][i];
      const u = rows[0][i];
      rows[0][i] ^= t ^ xt(rows[0][i] ^ rows[1][i]);
      rows[1][i] ^= t ^ xt(rows[1][i] ^ rows[2][i]);
      rows[2][i] ^= t ^ xt(rows[2][i] ^ rows[3][i]);
      rows[3][i] ^= t ^ xt(rows[3][i] ^ u);
    }
  }
  _block(value) {
    const rows = this._rows(value);
    this._addCon(rows, this.keys.slice(0, 4));
    for (const i of [1, 2]) {
      this._sub(rows); this._shift(rows);
      if (i === 1) { this._shiftCon(rows); this._mix(rows); }
      this._addCon(rows, this.keys.slice(i * 4, (i + 1) * 4));
    }
    this._add(rows, this.keys.slice(4, 8));
    return this._flat(rows);
  }
  encrypt(data, iv) {
    const src = Buffer.from(data);
    const b = (idx) => (idx < src.length ? src[idx] : 0);
    const plaintext = Buffer.alloc(32);
    for (let i = 0; i < 31; i++) {
      const at = i * 8;
      let n = (b(at) >> 4) & 2;
      n |= b(at + 1) & 64;
      n |= (b(at + 2) >> 2) & 1;
      n |= (b(at + 3) << 3) & 128;
      n |= (b(at + 4) >> 1) & 4;
      n |= (b(at + 5) << 3) & 16;
      n |= (b(at + 6) << 5) & 32;
      n |= (b(at + 7) >> 4) & 8;
      plaintext[i] = n & 255;
    }
    plaintext[31] = 1;
    const blocks = [];
    let previous = Buffer.from(iv);
    for (let i = 0; i < 32; i += 16) {
      const chunk = Buffer.from(plaintext.subarray(i, i + 16).map((v, k) => v ^ previous[k]));
      const value = this._block(chunk);
      blocks.push(value);
      previous = value;
    }
    const key = Buffer.concat(blocks);
    const origLen = src.length;
    const out = Buffer.concat([src, Buffer.alloc(31 * 8)]);
    for (let i = 0; i < 31; i++) {
      const at = i * 8, k = key[i];
      out[at] = (out[at] & 0xdf) | ((k << 4) & 32);
      out[at + 1] = (out[at + 1] & 0xbf) | (k & 64);
      out[at + 2] = (out[at + 2] & 0xfb) | ((k << 2) & 4);
      out[at + 3] = (out[at + 3] & 0xef) | ((k >> 3) & 16);
      out[at + 4] = (out[at + 4] & 0xf7) | ((k + k) & 8);
      out[at + 5] = (out[at + 5] & 0xfd) | ((k >> 3) & 2);
      out[at + 6] = (out[at + 6] & 0xfe) | ((k >> 5) & 1);
      out[at + 7] = (out[at + 7] & 0x7f) | ((k << 4) & 128);
    }
    return Buffer.concat([Buffer.from([key[key.length - 1]]), out.subarray(0, origLen)]);
  }
}

// ---------------------------------------------------------------------------
// protobuf helpers
// ---------------------------------------------------------------------------
function varint(value) {
  let v = BigInt(value);
  if (v < 0n) v = v & U64;
  const out = [];
  while (v > 127n) { out.push(Number((v & 127n) | 128n)); v >>= 7n; }
  out.push(Number(v));
  return Buffer.from(out);
}
function f(tag, value, type = 'string') { return { tag, value, type }; }
function proto(fields) {
  const parts = [];
  for (const field of fields) {
    const { tag, value, type } = field;
    if (type === 'sint') {
      const n = BigInt(value);
      const z = n < 0n ? (-n) * 2n - 1n : n * 2n;
      parts.push(varint(tag << 3), varint(z));
    } else if (type === 'float') {
      const b = Buffer.alloc(4); b.writeFloatLE(Number(value), 0);
      parts.push(varint((tag << 3) | 5), b);
    } else {
      const buf = Buffer.isBuffer(value) ? value : Buffer.from(String(value));
      if (buf.length > 0) parts.push(varint((tag << 3) | 2), varint(buf.length), buf);
    }
  }
  return Buffer.concat(parts);
}

// ---------------------------------------------------------------------------
// xmxor（v3 / v5 共用）
// ---------------------------------------------------------------------------
function xmxor(data, key) {
  const n = data.length;
  const encoded = new Uint8Array(n);
  for (let i = 0; i < n; i++) {
    const at = (i * 4) & 28;
    const d0 = key[at], d1 = key[at + 1], v = data[i];
    let d2 = ((((v << 4) | (v >>> 4)) & 255) + d0) >>> 0;
    d2 = ((~d2) >>> 0) ^ d1;
    d2 = (((d2 & 255) << 3) | ((d2 & 255) >>> 5)) & 255;
    d2 = (d2 + d1) & 255;
    d2 = (d2 ^ d0) & 255;
    encoded[n - i - 1] = (~d2) & 255;
  }
  const last = encoded[n - 1] ^ encoded[n - 2];
  const first = encoded[0];
  encoded[0] = ((~last & 255) + first) & 255;
  encoded[1] = ((encoded[0] ^ encoded[n - 1] ^ 254) + encoded[1]) & 255;
  encoded[2] = (encoded[2] + (((last - first) & 255) ^ (((encoded[1] << 3) | (encoded[1] >>> 5)) & 255) ^ 2)) & 255;
  for (let i = 0; i < n - 4; i++) {
    const temp = ((((encoded[i + 2] << 3) | (encoded[i + 2] >>> 5)) & 255) ^ encoded[i + 1] ^ (i + 3)) & 0xffffffff;
    encoded[i + 3] = ((~temp & 255) + encoded[i + 3]) & 255;
  }
  encoded[n - 1] ^= encoded[n - 2];
  let total = 0;
  for (let i = 0; i < n - 1; i++) total += encoded[i + 1];
  encoded[0] = ((encoded[0] ^ encoded[1]) + total) & 255;
  return Buffer.from(encoded);
}

// ---------------------------------------------------------------------------
// v3 x-Medusa（v04.06 播放/浏览族）
// ---------------------------------------------------------------------------
const V3_PROCESS_NONCE = crypto.randomBytes(18).toString('base64url');
const V3_PROCESS_STARTED = Date.now();
const V3_SIGN_KEY = Buffer.from('8ebdfa3806ecc5cee79423e6029ed82540bc2218bb7eaef71cb691f7aa8aa2f5', 'hex');

function v3DeviceProto(deviceId) {
  return proto([
    f(1, 1, 'sint'), f(2, 2, 'sint'), f(3, '8662'), f(4, deviceId), f(5, V3_PROCESS_NONCE),
    f(6, '!noperm!'), f(7, -888888, 'sint'), f(8, -888888, 'sint'), f(9, 3, 'sint'),
    f(10, -888888, 'sint'), f(11, '!notset!'), f(12, 'Asia/Shanghai,8'), f(13, 'zh_CN'),
    f(14, 4, 'sint'), f(16, 0, 'float'), f(17, 0, 'float'), f(18, 0, 'float'), f(19, 0, 'float'),
    f(20, 0, 'float'), f(21, 0, 'float'), f(22, '16'), f(23, 41, 'sint'), f(24, 36, 'sint'),
    f(25, V3_PROCESS_STARTED, 'sint'), f(26, V3_PROCESS_STARTED, 'sint'), f(27, V3_PROCESS_STARTED, 'sint'),
    f(28, V3_PROCESS_STARTED, 'sint'), f(29, -1, 'sint'), f(30, '25053RT47C'), f(31, 'Redmi'),
    f(32, '25053RT47C'), f(33, '25053RT47C'), f(34, 'Xiaomi'), f(35, 'Redmi'), f(36, 'Redmi'),
    f(38, 31, 'sint'),
  ]);
}

function keyHashV3(signKey, rnd) {
  const digest = sm3(Buffer.concat([signKey, le32(rnd), signKey]));
  const d1 = (rnd >>> 16) & 255;
  let d2 = (((d1 << 11) | (rnd >>> 24)) ^ (d1 >>> 5) ^ d1) >>> 0;
  d2 = (~d2) >>> 0;
  return [digest, le32(d2)];
}

function buildMedusaV3(url, bodyBuf, khronos, device) {
  const bodyMd5 = bodyBuf && bodyBuf.length ? md5Raw(bodyBuf) : Buffer.alloc(16);
  const query = url.includes('?') ? url.slice(url.indexOf('?') + 1) : '';
  const querySm3 = sm3(Buffer.from(query));
  const tsBytes = le32(khronos);
  const queryBodyTs = hashF13V3(querySm3, bodyMd5, tsBytes, khronos);
  const nested = proto([f(1, 111, 'sint'), f(2, 10, 'sint'), f(3, 694367, 'sint'), f(5, 586952199, 'sint')]);
  const messageRand = randomU32();
  const envLaunch = randomInt(100, 120);
  const envPid = randomInt(10001, 12000);
  const env = proto([
    f(1, envLaunch, 'sint'), f(2, 146331399, 'sint'), f(3, 146331396, 'sint'), f(5, 7, 'sint'),
    f(6, 'v04.06.04.03-bugfix'), f(7, envPid, 'sint'), f(12, v3DeviceProto(device.device_id), 'message'),
    f(13, proto([f(1, Math.floor(Date.now() / 1000), 'sint'), f(2, -2, 'sint'), f(4, 200, 'sint')]), 'message'),
    f(14, device.version_name),
  ]);
  const queryHash = sm3(Buffer.concat([Buffer.from(query), bodyMd5, Buffer.from('none')]));
  const message = proto([
    f(1, Buffer.from('f7e85ffad7d7dc3bd62ac87057cf6118', 'hex')), f(2, 3, 'sint'), f(3, messageRand, 'sint'),
    f(4, '8662'), f(5, device.device_id), f(6, '1588093228'), f(7, device.version_name),
    f(8, 'v04.06.04-ml-android'), f(9, 67503104, 'sint'), f(10, Buffer.from('4001000000000000', 'hex')),
    f(12, khronos, 'sint'), f(13, queryBodyTs), f(14, querySm3.subarray(0, 6)), f(15, nested, 'message'),
    f(16, V3_PROCESS_NONCE), f(17, khronos, 'sint'), f(19, queryHash), f(20, 'none'), f(21, 312, 'sint'),
    f(23, env, 'message'),
    f(24, '{"cmr":16777216,"cmr2":16777216,"un_h":1879194040,"vpn":0,"kd":0,"fkd":3672518972,"pd":-1872573247,"dyn":"","do":0,"tk":true}'),
  ]);
  const rnd = randomU32();
  const [hashOut, seed] = keyHashV3(V3_SIGN_KEY, rnd);
  let transformed = Buffer.concat([Buffer.from('4001000000000000', 'hex'), xmxor(message, hashOut)]).reverse();
  for (let i = 0; i < transformed.length; i++) transformed[i] ^= seed[(~i) & 3];
  const check = (((querySm3[0] & 63) << 14) | 0x18000001 | ((queryBodyTs[0] & 63) << 8)) >>> 0;
  const packed = Buffer.concat([
    Buffer.from([0x35]), le32(randomU32()), le32(check), transformed,
    Buffer.from([(rnd >>> 16) & 255, (rnd >>> 24) & 255]),
  ]);
  const encrypted = new AesV3V3(Buffer.from('f1593376766ea98d34f31b057a9d5be4', 'hex'), khronos)
    .encrypt(packed, Buffer.from('1fe109a4125283f418de9e051a969e12', 'hex'));
  const version = Buffer.from('03000000f7e85ffad7d7dc3bd62ac87057cf6118', 'hex');
  const prefix = Buffer.alloc(20);
  for (let i = 0; i < 20; i += 4) prefix.writeUInt32LE((version.readUInt32LE(i) ^ khronos) >>> 0, i);
  return Buffer.concat([prefix, Buffer.from([rnd & 255, (rnd >>> 8) & 255, 0, 1]), encrypted]).toString('base64');
}

// ---------------------------------------------------------------------------
// v5 x-Medusa（v04.10.03 播放族）
// ---------------------------------------------------------------------------
const V5_MAGIC = Buffer.from('2d4b4fca49750d433fb5ae2c226dcc56', 'hex');
const V5_LICENSE = '646637794';
const V5_SIGN_KEY = Buffer.from('b23c2a470a20d105dc3f8c4438f8272ed46d6c89ffdcdedd5108698d26e9489d', 'hex');
const V5_FIELD21 = 369; // 7.4.7.32 实际网络请求值（旧值 312/377 会被判无效签名返回 200/0B）

class SignerV5 {
  constructor(device) {
    this.device = device;
    const nonce = crypto.randomBytes(18).toString('base64url'); // 24 chars
    this.processNonce = nonce;
    this.deviceToken = 'A' + (nonce + 'AAAAAAAAAAAAAAAAAAAAAAAA').slice(0, 24);
    this.processStarted = Date.now();
  }
  medusaV5(url, bodyBuf, ts) {
    const who = this.device;
    const query = url.includes('?') ? url.slice(url.indexOf('?') + 1) : '';
    const querySm3 = sm3(Buffer.from(query));
    const bodyMd5 = bodyBuf && bodyBuf.length ? md5Raw(bodyBuf) : Buffer.alloc(16);
    const f13 = hashF13V5(querySm3, bodyMd5, ts);
    const flags = Buffer.alloc(8);
    const version = who.version_name;
    const brand = who.device_brand || 'HONOR';
    const dtype = who.device_type;
    const envLaunch = randomInt(100, 120);
    const envPid = randomInt(10001, 12000);
    const deviceInfo = proto([
      f(1, 1, 'sint'), f(2, 2, 'sint'), f(3, '8662'), f(4, who.device_id),
      f(5, this.deviceToken), f(6, '!noperm!'),
      f(7, -888888, 'sint'), f(8, -888888, 'sint'), f(9, 3, 'sint'), f(10, -888888, 'sint'),
      f(11, '!notset!'), f(12, 'Asia/Shanghai,8'), f(13, 'zh_CN'), f(14, 4, 'sint'),
      f(16, 0, 'float'), f(17, 0, 'float'), f(18, 0, 'float'), f(19, 0, 'float'), f(20, 0, 'float'), f(21, 0, 'float'),
      f(22, who.os_version), f(23, 41, 'sint'), f(24, 36, 'sint'),
      f(25, this.processStarted, 'sint'), f(26, this.processStarted, 'sint'), f(27, this.processStarted, 'sint'),
      f(28, Date.now(), 'sint'),
      f(29, -1, 'sint'), f(30, dtype), f(31, brand), f(32, dtype), f(33, dtype),
      f(34, brand), f(35, brand), f(36, brand), f(38, 31, 'sint'),
    ]);
    const env = proto([
      f(1, envLaunch, 'sint'), f(2, 247235599, 'sint'), f(3, 247235596, 'sint'),
      f(5, 7, 'sint'), f(6, 'v04.10.03.04-bugfix'), f(7, envPid, 'sint'), f(8, who.channel || 'update_64'),
      f(12, deviceInfo, 'message'),
      f(13, proto([f(1, ts, 'sint'), f(2, -2, 'sint'), f(4, 200, 'sint')]), 'message'),
      f(14, version),
    ]);
    const message = proto([
      f(1, V5_MAGIC), f(2, 5, 'sint'), f(3, randomU32(), 'sint'),
      f(4, '8662'), f(5, who.device_id), f(6, V5_LICENSE),
      f(7, version), f(8, 'v04.10.03-ml-android'), f(9, 0x040a0300, 'sint'),
      f(10, flags), f(12, ts, 'sint'), f(13, f13), f(14, querySm3.subarray(0, 6)),
      f(15, proto([f(1, 305, 'sint'), f(2, 4, 'sint'), f(3, 694367, 'sint'), f(5, 1621072674, 'sint')]), 'message'),
      f(16, this.deviceToken),
      f(17, ts, 'sint'), f(20, 'none'), f(21, V5_FIELD21, 'sint'), f(23, env, 'message'),
      f(24, '{"cmr":16777216,"cmr2":16777216,"un_h":11,"vpn":0,"kd":0,"dyn":"","do":1,"tk":true}'),
    ]);
    const nonce = randomU32();
    const key = V5_SIGN_KEY;
    const hash = sm3(Buffer.concat([key, le32(nonce), key]));
    const high = (nonce >>> 16) & 255;
    const seed = le32((~(((high << 11) | (nonce >>> 24)) ^ (high >>> 5) ^ high)) >>> 0);
    const transformed = Buffer.concat([flags, xmxor(message, hash)]).reverse();
    for (let i = 0; i < transformed.length; i++) transformed[i] ^= seed[(~i) & 3];
    const check = (0x18000001 | ((querySm3[0] & 63) << 14) | ((f13[0] & 63) << 8)) >>> 0;
    const packed = Buffer.concat([
      Buffer.from([0xca]), le32(randomU32()), le32(check), transformed,
      Buffer.from([(nonce >>> 16) & 255, (nonce >>> 24) & 255]),
    ]);
    const keyMd5 = md5Raw(key.subarray(0, 16));
    const ivMd5 = md5Raw(key.subarray(16, 32));
    const encrypted = new AesV3V5(keyMd5, ts).encrypt(packed, ivMd5);
    const prefix = Buffer.from(le32(5));
    const magicXor = Buffer.concat([prefix, V5_MAGIC]);
    const tsBytes = le32(ts);
    for (let i = 0; i < magicXor.length; i++) magicXor[i] ^= tsBytes[i & 3];
    return Buffer.concat([magicXor, Buffer.from([nonce & 255, (nonce >>> 8) & 255, 0, 1]), encrypted]).toString('base64');
  }
  helios(ts) { return xHelios(ts, V5_LICENSE); }
}

module.exports = {
  md5HexUpper, md5Raw, sm3, le32, be32, encodeValues, encodeURIComponentStrict,
  xGorgon, xLadon, xArgus, xHelios, branchOfV3, hashF13V3, buildMedusaV3,
  branchV5, hashF13V5, SignerV5, V5_FIELD21,
  gzipSync: (buf) => zlib.gzipSync(buf, { level: 9 }),
};
