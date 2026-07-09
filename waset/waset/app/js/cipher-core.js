/**
 * WASET — núcleo criptográfico (cifra de bloco original)
 * Arquitetura: SPN (rede de substituição-permutação) estilo Serpent, 32 rodadas
 * Chaves: 128 / 192 / 256 bits · Bloco: 128 bits
 *
 * Implementação em JavaScript puro, sem dependências externas.
 * Usa apenas ArrayBuffer, Uint32Array e SubtleCrypto (para PBKDF2).
 *
 * AVISO: cifra de bloco de projeto próprio, não auditada publicamente.
 * Recomendada apenas para estudo, prototipagem e uso não crítico.
 */

'use strict';

// ─── Léxico demótico (CDD_T) ─────────────────────────────────────
// Material de seed determinístico usado para gerar as S-boxes e constantes
// de rodada de forma reprodutível. Mantido por ser parte do design original
// do algoritmo (não é exibido na interface).
const CDD_T_LEXICON = [
  "t.t","ta","tb","tbh","tbn","tbw","tby","tmt","tmw","tmy","tn","tnw","tp","tpt",
  "tpy","tr","try","trp","ts","tsm","tst","tw","twt","tz","ta-wr","ta-mry","ta-nfr",
  "ta-rsy","ta-mht","ta-nn","ta-ry","ta-sn","ta-hnt","ta-hw","ta-bw","ta-dsr",
  "ta-bnr","ta-mry-Imn","ta-mry-Wsir","ta-mry-Ptah","ta-mry-Sbk","ta-mry-Mn",
  "ta-mry-Ra","ta-mry-Hw.t-Hr","ta-mry-Dhwty","ta-mry-Skr","ta-mry-Nwn","ta-mry-Inpw",
  "t3","t3w","t3y","t3-wr","t3-bhn","t3-nfr","t3-mry","t3-sty","t3-shm","t3-dsr",
  "t3-nn","t3-mr","t3-rsy","t3-mht","t3-bnr","t3-iht","tA","tAw","tAy","tbt","tbwt",
  "tbn.t","tp-rsy","tp-mht","tp-hsb","tp-tr","tp-rd","tp-ra","tpy-a","tpy-hrw",
  "tr-sp","tryt","trwt","tsm.t","tst.t","twt-ankh","twt-Imn","twt-Dhwty","t-Hnn",
  "t-Hw","t-nb","t-nfr","t-wAs","ta-khbt","ta-qly","ta-tfn","ta-tn","ta-qlly",
  "ta-di","ta-nbt","ta-nbt-tn","ta-nb-tn","ta-ld","ta-ry3","ta-rpyt","ta-mrwt",
  "ta-btnw","ta-btn","ta-bnj","ta-m3y","ta-wry","ta-wryt","ta-nm","ta-ns","ta-nt",
  "ta-nj","ta-nw","ta-shry","ta-shrt","ta-srs","ta-srd","ta-mAy-Inpw","ta-mAy-Ra",
  "ta-mAy-Mn","ta-mAy-Ptah","ta-mAy-Sbk","ta-mAy-Hr","ta-ht","ta-ht-n-Wsr",
  "ta-ht-n-Mn","ta-ht-n-Sbk","ta-ht-n-Imn","ta-ht-n-Ra","tkr","tks","tkt","tkn",
  "tlm","tln","tls","tlt","tmA","tmAt","tmw.t","tmy.t","tnA","tnAt","tnj","tnm",
  "tns","tnt","tpH","tpHt","tpht-n-Ra","trH","trj","tryt.t","trs","tsf","tsh",
  "tsj","tsk","tsp","twA","twAt","twj","twk","twr","twry","twryt","tHn","tHnj",
  "tHnt","tHw","tHwt","tS","tSr","tSrt","tSw","tX","tXn","tXr","tz.t","tzj",
  "tzm","tzp","td","tdj","tdn","tds","tdt","tp-a","tp-Ha.t","tp-nfr","tp-n-Ra",
  "tp-n-Dhwty","tp-n-Imn","tp-n-Ptah","tp-n-Sbk","tp-n-Wsir","tA-mry","tA-mHw",
  "tA-Smaw","tA-wr.t","tA-wr","tA-dsr","tAwy","tAwy-Imn","tAwy-Ra","ta-iht",
  "ta-iht-n-Mn","ta-iht-n-Ra","ta-di.t","ta-di.t-Imn","ta-di.t-Ra","ta-di.t-Hr",
  "ta-di.t-Sbk","ta-di.t-Ptah","ta-Hwt","ta-Hwt-Hr","ta-Hwt-Nbw","ta-Hwt-Ptah",
  "ta-Hwt-Sbk","ta-Hwt-nTr","ta-Hwt-nTr.t","ta-Sfyt","ta-Srit","ta-Sftyw",
  "ta-Xbs","ta-Xr","ta-Xrd","ta-Xsf","ta-Xt","ta-Xnw","ta-gb","ta-gm","ta-gn",
  "ta-gH","ta-gs","ta-gt","ta-qA","ta-qAy","ta-qb","ta-qd","ta-qj","ta-qm",
  "ta-kA","ta-kAy","ta-kb","ta-km","ta-kn","ta-kr","ta-ks","ta-kt","twn","twnw",
  "twy","twyt","Tfn","Tfn.t","Tft","Tn","Tnj","Tnt","Tnw","Tr","Trj","Trt","Trw",
  "Ts","Tsj","Tst","Tsw","Tw","Twj","Twk","Twt","Tx","Txj","Txt","Tz","Tzj","Tzt"
];
const SEED_MATERIAL = CDD_T_LEXICON;

// ─── Utilitários de 32 bits ───────────────────────────────────────
const rol32 = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;

function _strToBytes(s) {
  const enc = new TextEncoder();
  return enc.encode(s);
}

// Hash simples (não criptográfico) usado só para gerar constantes fixas do
// design da cifra (S-boxes / round constants), de forma determinística.
function _simpleHash(data /*Uint8Array*/) {
  let h1 = 0x811c9dc5 >>> 0, h2 = 0xdeadbeef >>> 0;
  for (let i = 0; i < data.length; i++) {
    h1 ^= data[i]; h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 ^= data[i]; h2 = Math.imul(h2, 0x01000193) >>> 0;
    h1 ^= (h2 >>> 13); h2 ^= (h1 << 3);
  }
  const out = new Uint8Array(64);
  let a = h1, b = h2, c = 0x9e3779b9 >>> 0, d = 0x517cc1b7 >>> 0;
  for (let i = 0; i < 64; i += 4) {
    a = (Math.imul(a, 0x6c62272e) ^ b) >>> 0;
    b = (Math.imul(b, 0x6c62272e) ^ c) >>> 0;
    c = (Math.imul(c, 0x6c62272e) ^ d) >>> 0;
    d = (Math.imul(d, 0x6c62272e) ^ a) >>> 0;
    out[i]   = a & 0xff; out[i+1] = (a>>>8) & 0xff;
    out[i+2] = b & 0xff; out[i+3] = (b>>>8) & 0xff;
  }
  return out;
}

// ─── Geração de S-boxes ───────────────────────────────────────────
function _deriveSBoxes() {
  const sboxes = [];
  const seed = _strToBytes("WASET:BLOCKCIPHER:V1");
  for (let i = 0; i < 8; i++) {
    const words = SEED_MATERIAL.slice(i * 30, (i + 1) * 30);
    const material = _strToBytes([i, ...seed, "|", ...words].join(""));
    const h = _simpleHash(material);
    const perm = Array.from({length: 16}, (_, k) => k);
    for (let j = 15; j > 0; j--) {
      const k = h[j % h.length] % (j + 1);
      [perm[j], perm[k]] = [perm[k], perm[j]];
    }
    sboxes.push(perm);
  }
  return sboxes;
}

function _deriveInvSBoxes(sboxes) {
  return sboxes.map(sb => {
    const inv = new Array(16);
    for (let x = 0; x < 16; x++) inv[sb[x]] = x;
    return inv;
  });
}

// ─── Constantes "nothing-up-my-sleeve" (partes fracionárias de logaritmos) ─
// frac(ln 404), frac(ln 403), frac(ln 900), representadas como uint32.
const LOG_K404 = 0x005CB9B6;
const LOG_K403 = 0xFFBA4E78;
const LOG_K900 = 0xCD69BE42;
const LOG_CONSTANTS = [LOG_K404, LOG_K403, LOG_K900];

// ─── Constantes de rodada ─────────────────────────────────────────
function _deriveRoundConstants() {
  const rc = new Array(32);
  for (let i = 0; i < 32; i++) {
    const word = SEED_MATERIAL[i % SEED_MATERIAL.length];
    const material = _strToBytes(`RC:${i}:${word}:WASET`);
    const h = _simpleHash(material);
    rc[i] = ((h[0]<<24)|(h[1]<<16)|(h[2]<<8)|h[3]) >>> 0;
  }
  return rc;
}

// ─── Camada S-box (lookup em tempo constante) ─────────────────────
function _applySBox(sb, x0, x1, x2, x3) {
  let r0=0,r1=0,r2=0,r3=0;
  for (let bit = 0; bit < 32; bit++) {
    const nibble = ((x0>>>bit)&1) | (((x1>>>bit)&1)<<1) |
                   (((x2>>>bit)&1)<<2) | (((x3>>>bit)&1)<<3);
    let out = 0;
    for (let j = 0; j < 16; j++) {
      const eq = 1 - Math.min(1, nibble ^ j);
      out |= eq * sb[j];
    }
    r0 |= ((out>>>0)&1) << bit;
    r1 |= ((out>>>1)&1) << bit;
    r2 |= ((out>>>2)&1) << bit;
    r3 |= ((out>>>3)&1) << bit;
  }
  return [r0>>>0, r1>>>0, r2>>>0, r3>>>0];
}

// ─── Permutação linear ────────────────────────────────────────────
function _linearTransform(x0, x1, x2, x3) {
  x0 = rol32(x0, 13);
  x2 = rol32(x2, 3);
  x1 = (x1 ^ x0 ^ x2) >>> 0;
  x3 = (x3 ^ x2 ^ ((x0 << 3) >>> 0)) >>> 0;
  x1 = rol32(x1, 1);
  x3 = rol32(x3, 7);
  x0 = (x0 ^ x1 ^ x3) >>> 0;
  x2 = (x2 ^ x3 ^ ((x1 << 7) >>> 0)) >>> 0;
  x0 = rol32(x0, 5);
  x2 = rol32(x2, 22);
  return [x0, x1, x2, x3];
}

function _invLinearTransform(x0, x1, x2, x3) {
  x2 = rol32(x2, 10);
  x0 = rol32(x0, 27);
  x2 = (x2 ^ x3 ^ ((x1 << 7) >>> 0)) >>> 0;
  x0 = (x0 ^ x1 ^ x3) >>> 0;
  x3 = rol32(x3, 25);
  x1 = rol32(x1, 31);
  x3 = (x3 ^ x2 ^ ((x0 << 3) >>> 0)) >>> 0;
  x1 = (x1 ^ x0 ^ x2) >>> 0;
  x2 = rol32(x2, 29);
  x0 = rol32(x0, 19);
  return [x0>>>0, x1>>>0, x2>>>0, x3>>>0];
}

// ─── Expansão de chave ────────────────────────────────────────────
const SBOXES     = _deriveSBoxes();
const INV_SBOXES = _deriveInvSBoxes(SBOXES);
const ROUND_CONSTS = _deriveRoundConstants();
const PHI = 0x9E3779B9;

function keySchedule(key /*Uint8Array 16|24|32*/) {
  if (![16,24,32].includes(key.length)) throw new Error("Chave deve ter 128/192/256 bits");
  const padded = new Uint8Array(32);
  padded.set(key);
  if (key.length < 32) padded[key.length] = 0x01;

  const w = new Uint32Array(140);
  const dv = new DataView(padded.buffer);
  for (let i = 0; i < 8; i++) w[i] = dv.getUint32(i*4, true);

  for (let i = 8; i < 140; i++) {
    let val = (w[i-8] ^ w[i-5] ^ w[i-3] ^ w[i-1] ^ PHI ^ (i-8)) >>> 0;
    val = (val ^ ROUND_CONSTS[(i-8) % 32]) >>> 0;
    const lc = LOG_CONSTANTS[i % 3];
    val = (val ^ rol32(lc, (i*7) % 32)) >>> 0;
    w[i] = rol32(val, 11);
  }

  const subkeys = [];
  for (let r = 0; r < 33; r++) {
    const sb = SBOXES[(32 - r) % 8];
    const [a,b,c,d] = _applySBox(sb, w[4*r], w[4*r+1], w[4*r+2], w[4*r+3]);
    subkeys.push([a,b,c,d]);
  }
  return subkeys;
}

// ─── Encrypt / Decrypt bloco ──────────────────────────────────────
function encryptBlock(block /*Uint8Array 16*/, subkeys) {
  const dv = new DataView(block.buffer, block.byteOffset);
  let b0=dv.getUint32(0,true), b1=dv.getUint32(4,true),
      b2=dv.getUint32(8,true), b3=dv.getUint32(12,true);

  for (let r = 0; r < 32; r++) {
    const [k0,k1,k2,k3] = subkeys[r];
    b0=(b0^k0)>>>0; b1=(b1^k1)>>>0; b2=(b2^k2)>>>0; b3=(b3^k3)>>>0;
    [b0,b1,b2,b3] = _applySBox(SBOXES[r%8], b0,b1,b2,b3);
    if (r < 31) [b0,b1,b2,b3] = _linearTransform(b0,b1,b2,b3);
  }
  const [k0,k1,k2,k3] = subkeys[32];
  b0=(b0^k0)>>>0; b1=(b1^k1)>>>0; b2=(b2^k2)>>>0; b3=(b3^k3)>>>0;

  const out = new Uint8Array(16);
  const odv = new DataView(out.buffer);
  odv.setUint32(0,b0,true); odv.setUint32(4,b1,true);
  odv.setUint32(8,b2,true); odv.setUint32(12,b3,true);
  return out;
}

function decryptBlock(block /*Uint8Array 16*/, subkeys) {
  const dv = new DataView(block.buffer, block.byteOffset);
  let b0=dv.getUint32(0,true), b1=dv.getUint32(4,true),
      b2=dv.getUint32(8,true), b3=dv.getUint32(12,true);

  const [k0f,k1f,k2f,k3f] = subkeys[32];
  b0=(b0^k0f)>>>0; b1=(b1^k1f)>>>0; b2=(b2^k2f)>>>0; b3=(b3^k3f)>>>0;

  for (let r = 31; r >= 0; r--) {
    if (r < 31) [b0,b1,b2,b3] = _invLinearTransform(b0,b1,b2,b3);
    [b0,b1,b2,b3] = _applySBox(INV_SBOXES[r%8], b0,b1,b2,b3);
    const [k0,k1,k2,k3] = subkeys[r];
    b0=(b0^k0)>>>0; b1=(b1^k1)>>>0; b2=(b2^k2)>>>0; b3=(b3^k3)>>>0;
  }

  const out = new Uint8Array(16);
  const odv = new DataView(out.buffer);
  odv.setUint32(0,b0,true); odv.setUint32(4,b1,true);
  odv.setUint32(8,b2,true); odv.setUint32(12,b3,true);
  return out;
}

// ─── Padding PKCS#7 ────────────────────────────────────────────────
function pad(data) {
  const padLen = 16 - (data.length % 16);
  const out = new Uint8Array(data.length + padLen);
  out.set(data);
  out.fill(padLen, data.length);
  return out;
}
function unpad(data) {
  const padLen = data[data.length - 1];
  if (padLen < 1 || padLen > 16 || padLen > data.length) throw new Error("Padding inválido");
  return data.slice(0, data.length - padLen);
}

function xorBytes(a, b) {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ (b[i] || 0);
  return out;
}

function ctEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// ─── Modo CBC ─────────────────────────────────────────────────────
function cbcEncrypt(plaintext, subkeys, iv) {
  const padded = pad(plaintext);
  const ct = new Uint8Array(padded.length);
  let prev = iv;
  for (let i = 0; i < padded.length; i += 16) {
    const block = xorBytes(padded.slice(i, i+16), prev);
    const enc = encryptBlock(block, subkeys);
    ct.set(enc, i);
    prev = enc;
  }
  return ct;
}

function cbcDecrypt(ciphertext, subkeys, iv) {
  const pt = new Uint8Array(ciphertext.length);
  let prev = iv;
  for (let i = 0; i < ciphertext.length; i += 16) {
    const block = ciphertext.slice(i, i+16);
    const dec = decryptBlock(block, subkeys);
    pt.set(xorBytes(dec, prev), i);
    prev = block;
  }
  return unpad(pt);
}

// ─── Modo CTR ─────────────────────────────────────────────────────
function _incCounter(ctr) {
  const out = new Uint8Array(ctr);
  for (let i = 15; i >= 0; i--) {
    if (++out[i] !== 0) break;
  }
  return out;
}

function ctrCrypt(data, subkeys, nonce) {
  const out = new Uint8Array(data.length);
  let ctr = new Uint8Array(nonce);
  for (let i = 0; i < data.length; i += 16) {
    const ks = encryptBlock(ctr, subkeys);
    const chunk = data.slice(i, i+16);
    for (let j = 0; j < chunk.length; j++) out[i+j] = chunk[j] ^ ks[j];
    ctr = _incCounter(ctr);
  }
  return out;
}

// ─── GF(2^128) para GCM ───────────────────────────────────────────
const GCM_POLY = BigInt("0xe1000000000000000000000000000000");
const MASK128  = (BigInt(1) << BigInt(128)) - BigInt(1);

function gf128Mul(X, Y) {
  let Z = BigInt(0);
  X = BigInt(X); Y = BigInt(Y);
  for (let i = 0; i < 128; i++) {
    if (Y & (BigInt(1) << BigInt(127))) Z ^= X;
    Y = (Y << BigInt(1)) & MASK128;
    if (X & BigInt(1)) X = (X >> BigInt(1)) ^ GCM_POLY;
    else X >>= BigInt(1);
  }
  return Z;
}

function bytesToBigInt(b) {
  let n = BigInt(0);
  for (let i = 0; i < 16; i++) n = (n << BigInt(8)) | BigInt(b[i] || 0);
  return n;
}

function bigIntToBytes(n) {
  const out = new Uint8Array(16);
  for (let i = 15; i >= 0; i--) { out[i] = Number(n & BigInt(0xff)); n >>= BigInt(8); }
  return out;
}

function kghash(H_bytes, aad, ciphertext) {
  const H = bytesToBigInt(H_bytes);
  function pad16(b) {
    const rem = b.length % 16;
    if (rem === 0) return b;
    const p = new Uint8Array(b.length + 16 - rem);
    p.set(b); return p;
  }
  let X = BigInt(0);
  const aadP = pad16(aad), ctP = pad16(ciphertext);
  for (let i = 0; i < aadP.length; i += 16)
    X = gf128Mul(X ^ bytesToBigInt(aadP.slice(i,i+16)), H);
  for (let i = 0; i < ctP.length; i += 16)
    X = gf128Mul(X ^ bytesToBigInt(ctP.slice(i,i+16)), H);
  const lenBlock = (BigInt(aad.length * 8) << BigInt(64)) | BigInt(ciphertext.length * 8);
  X = gf128Mul(X ^ lenBlock, H);
  return bigIntToBytes(X);
}

// ─── Modo GCM ─────────────────────────────────────────────────────
function gcmEncrypt(plaintext, subkeys, aad, nonce12) {
  const H = encryptBlock(new Uint8Array(16), subkeys);
  const j0 = new Uint8Array(16);
  j0.set(nonce12); j0[15] = 1;
  const ekj0 = encryptBlock(j0, subkeys);
  const ctr0 = new Uint8Array(16);
  ctr0.set(nonce12); ctr0[15] = 2;
  const ct = ctrCrypt(plaintext, subkeys, ctr0);
  const ghash = kghash(H, aad, ct);
  const tag = xorBytes(ghash, ekj0);
  return { ct, tag };
}

function gcmDecrypt(ciphertext, subkeys, aad, nonce12, tag) {
  const H = encryptBlock(new Uint8Array(16), subkeys);
  const j0 = new Uint8Array(16);
  j0.set(nonce12); j0[15] = 1;
  const ekj0 = encryptBlock(j0, subkeys);
  const ghash = kghash(H, aad, ciphertext);
  const expectedTag = xorBytes(ghash, ekj0);
  if (!ctEqual(tag, expectedTag)) throw new Error("AUTH_FAIL");
  const ctr0 = new Uint8Array(16);
  ctr0.set(nonce12); ctr0[15] = 2;
  return ctrCrypt(ciphertext, subkeys, ctr0);
}

// ─── KDF via SubtleCrypto (async) ────────────────────────────────
async function deriveKey(password, saltHex, keyBits) {
  const salt = hexToBytes(saltHex);
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name:"PBKDF2", salt, iterations:310000, hash:"SHA-256" },
    keyMaterial, keyBits
  );
  return new Uint8Array(bits);
}

// ─── MAC standalone (HMAC-like, baseado na própria cifra) ────────
function macSign(key, message) {
  const ki = new Uint8Array(key.length);
  const ko = new Uint8Array(key.length);
  for (let i = 0; i < key.length; i++) { ki[i] = key[i] ^ 0x36; ko[i] = key[i] ^ 0x5c; }
  const skInner = keySchedule(ki.slice(0, 16));
  const skOuter = keySchedule(ko.slice(0, 16));
  const lenBytes = new Uint8Array(8);
  new DataView(lenBytes.buffer).setBigUint64(0, BigInt(message.length), false);
  const innerData = new Uint8Array([...message, ...lenBytes]);
  const innerPadded = pad(innerData);
  const innerCT = new Uint8Array(innerPadded.length);
  let prev = new Uint8Array(16);
  for (let i = 0; i < innerPadded.length; i += 16) {
    const blk = xorBytes(innerPadded.slice(i,i+16), prev);
    const enc = encryptBlock(blk, skInner);
    innerCT.set(enc, i); prev = enc;
  }
  const innerTag = innerCT.slice(-32, innerCT.length);
  const outerPadded = pad(innerTag.slice(0, 16));
  const outerCT = new Uint8Array(outerPadded.length);
  prev = new Uint8Array(16);
  for (let i = 0; i < outerPadded.length; i += 16) {
    const blk = xorBytes(outerPadded.slice(i,i+16), prev);
    const enc = encryptBlock(blk, skOuter);
    outerCT.set(enc, i); prev = enc;
  }
  return outerCT.slice(0, 32);
}

function macVerify(key, message, tag) {
  const expected = macSign(key, message);
  if (!ctEqual(expected, tag)) throw new Error("MAC_FAIL");
  return true;
}

// ─── Utilitários hex ──────────────────────────────────────────────
function bytesToHex(b) {
  return Array.from(b).map(x => x.toString(16).padStart(2,'0')).join('');
}
function hexToBytes(h) {
  h = h.replace(/\s/g,'');
  if (h.length % 2) throw new Error("Hex inválido");
  const out = new Uint8Array(h.length/2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i*2,i*2+2),16);
  return out;
}
function randomBytes(n) {
  const b = new Uint8Array(n); crypto.getRandomValues(b); return b;
}

// ─── Estimador de entropia ────────────────────────────────────────
function estimateEntropy(pw) {
  let cs = 0;
  if (/[a-z]/.test(pw)) cs += 26;
  if (/[A-Z]/.test(pw)) cs += 26;
  if (/[0-9]/.test(pw)) cs += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) cs += 32;
  if (cs === 0) return { bits: 0, label: "vazia", pct: 0 };
  const bits = pw.length * Math.log2(cs);
  const labels = [
    [28, "muito fraca"], [40, "fraca"], [60, "razoável"], [80, "boa"], [Infinity, "excelente"]
  ];
  const label = labels.find(([t]) => bits < t)[1];
  return { bits, label, pct: Math.min(100, bits / 100 * 100) };
}

// ─── Export ───────────────────────────────────────────────────────
window.CipherCore = {
  CDD_T_LEXICON,
  keySchedule, encryptBlock, decryptBlock,
  cbcEncrypt, cbcDecrypt,
  ctrCrypt,
  gcmEncrypt, gcmDecrypt,
  macSign, macVerify,
  deriveKey,
  bytesToHex, hexToBytes, randomBytes, ctEqual,
  estimateEntropy,
  pad, unpad,
};
