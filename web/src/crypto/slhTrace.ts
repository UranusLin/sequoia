// A step-by-step SLH-DSA-SHA2-128s verifier (FIPS 205, Algorithms 4, 5, 8, 11,
// 13, 17, 20, 24), ported line for line from p/slhdsa (hash.gno, trees.gno,
// address.gno). It returns every intermediate value the realm computes: the
// message digest, the 14 FORS roots and the FORS public key (the core), the
// root of each of the 7 hypertree layers (the rings), and the final comparison
// with PK.root (the bark). The diagram on the site is drawn from this record.
import { sha256 } from '@noble/hashes/sha2.js';

export const P = {
  name: 'SLH-DSA-SHA2-128s',
  n: 16,
  h: 63,
  d: 7,
  hp: 9,
  a: 12,
  k: 14,
  lgw: 4,
  m: 30,
  w: 16,
  len1: 32,
  len2: 3,
  wotsLen: 35,
  csumLen: 2,
  csumShift: 4,
  mdLen: 21,
  treeLen: 7,
  leafLen: 2,
  treeBits: 54,
  leafBits: 9,
  forsSigLen: 14 * 13 * 16,
  xmssSigLen: (35 + 9) * 16,
  sigLen: 7856,
  pkLen: 32,
} as const;

const N = P.n;
const THASH_OFFSET = 64;

// Address types (FIPS 205, Section 4.2).
const WOTS_HASH = 0;
const WOTS_PK = 1;
const TREE = 2;
const FORS_TREE = 3;
const FORS_ROOTS = 4;

/** Byte range [start, end) within the signature. */
export type Range = readonly [number, number];

export type DigestStage = {
  kind: 'digest';
  /** R, the randomiser: signature bytes 0-16. */
  range: Range;
  md: Uint8Array;
  idxTree: bigint;
  idxLeaf: number;
  hashes: number;
  out: Uint8Array; // md || idxTree || idxLeaf, for comparison with a reference trace
};

export type CoreStage = {
  kind: 'core';
  range: Range;
  /** The 14 FORS leaf indices selected by md and the root of each tree. */
  trees: { index: number; root: Uint8Array }[];
  out: Uint8Array; // the FORS public key: the value layer 0 signs
  hashes: number;
};

export type RingStage = {
  kind: 'ring';
  layer: number;
  idxTree: bigint;
  idxLeaf: number;
  wotsRange: Range;
  authRange: Range;
  /** F applications to finish the 35 WOTS+ chains (depends on the signed value). */
  chainSteps: number;
  wotsPk: Uint8Array;
  out: Uint8Array; // XMSS root of this layer
  hashes: number;
};

export type BarkStage = { kind: 'bark'; expected: Uint8Array; computed: Uint8Array; match: boolean };

export type Trace =
  | { ok: false; error: string }
  | {
      ok: true;
      valid: boolean;
      digest: DigestStage;
      core: CoreStage;
      rings: RingStage[];
      bark: BarkStage;
      totalHashes: number;
    };

class Adrs {
  b = new Uint8Array(22);
  setLayer(l: number) {
    this.b[0] = l;
  }
  setTree(t: bigint) {
    for (let i = 8; i >= 1; i--) {
      this.b[i] = Number(t & 0xffn);
      t >>= 8n;
    }
  }
  setTypeAndClear(y: number) {
    this.b[9] = y;
    this.b.fill(0, 10);
  }
  private put(off: number, v: number) {
    this.b[off] = (v >>> 24) & 0xff;
    this.b[off + 1] = (v >>> 16) & 0xff;
    this.b[off + 2] = (v >>> 8) & 0xff;
    this.b[off + 3] = v & 0xff;
  }
  private get(off: number) {
    return ((this.b[off] << 24) | (this.b[off + 1] << 16) | (this.b[off + 2] << 8) | this.b[off + 3]) >>> 0;
  }
  setKeyPair(i: number) {
    this.put(10, i);
  }
  getKeyPair() {
    return this.get(10);
  }
  setChain(i: number) {
    this.put(14, i);
  }
  setTreeHeight(i: number) {
    this.put(14, i);
  }
  setHash(i: number) {
    this.put(18, i);
  }
  setTreeIndex(i: number) {
    this.put(18, i);
  }
  getTreeIndex() {
    return this.get(18);
  }
  clone() {
    const a = new Adrs();
    a.b.set(this.b);
    return a;
  }
}

class Hasher {
  count = 0;
  private prefix: Uint8Array;
  constructor(pkSeed: Uint8Array) {
    this.prefix = new Uint8Array(THASH_OFFSET);
    this.prefix.set(pkSeed);
  }
  sha(x: Uint8Array): Uint8Array {
    this.count++;
    return sha256(x);
  }
  /** F, H or T_l: Trunc_n(SHA-256(PK.seed || toByte(0, 64-n) || ADRSc || m)). */
  thash(adrs: Adrs, ...parts: Uint8Array[]): Uint8Array {
    const len = parts.reduce((s, p) => s + p.length, 0);
    const buf = new Uint8Array(THASH_OFFSET + 22 + len);
    buf.set(this.prefix);
    buf.set(adrs.b, THASH_OFFSET);
    let off = THASH_OFFSET + 22;
    for (const p of parts) {
      buf.set(p, off);
      off += p.length;
    }
    return this.sha(buf).slice(0, N);
  }
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/** base_2b (Algorithm 4). */
export function base2b(x: Uint8Array, b: number, outLen: number): number[] {
  const out: number[] = [];
  let i = 0;
  let bits = 0;
  let total = 0;
  const mask = (1 << b) - 1;
  for (let o = 0; o < outLen; o++) {
    while (bits < b) {
      total = ((total << 8) | x[i++]) >>> 0;
      bits += 8;
    }
    bits -= b;
    out.push((total >>> bits) & mask);
    total &= (1 << bits) - 1; // keep only unread bits (avoids overflow in JS)
  }
  return out;
}

function toBig(b: Uint8Array): bigint {
  let x = 0n;
  for (const v of b) x = (x << 8n) | BigInt(v);
  return x;
}

/** H_msg (Section 11.2.1): MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m). */
function hMsg(h: Hasher, r: Uint8Array, pkSeed: Uint8Array, pkRoot: Uint8Array, m: Uint8Array) {
  const inner = h.sha(concat(r, pkSeed, pkRoot, m));
  const seed = concat(r, pkSeed, inner, new Uint8Array(4));
  const out: number[] = [];
  for (let c = 0; out.length < P.m; c++) {
    seed.set([(c >>> 24) & 0xff, (c >>> 16) & 0xff, (c >>> 8) & 0xff, c & 0xff], seed.length - 4);
    out.push(...h.sha(seed));
  }
  return Uint8Array.from(out.slice(0, P.m));
}

/** Merkle climb shared by Algorithms 11 and 17 (lines 8-18). */
function climb(h: Hasher, node: Uint8Array, auth: Uint8Array, height: number, idx: number, adrs: Adrs) {
  let ti = adrs.getTreeIndex();
  for (let j = 0; j < height; j++) {
    adrs.setTreeHeight(j + 1);
    const a = auth.subarray(j * N, (j + 1) * N);
    if (((idx >>> j) & 1) === 0) {
      ti = Math.floor(ti / 2);
      adrs.setTreeIndex(ti);
      node = h.thash(adrs, node, a);
    } else {
      ti = Math.floor((ti - 1) / 2);
      adrs.setTreeIndex(ti);
      node = h.thash(adrs, a, node);
    }
  }
  return node;
}

/** wots_pkFromSig (Algorithm 8). Returns the WOTS+ public key and the F steps taken. */
function wotsPkFromSig(h: Hasher, sig: Uint8Array, msg: Uint8Array, adrs: Adrs) {
  const digits = base2b(msg, P.lgw, P.len1);
  let csum = 0;
  for (const d of digits) csum += P.w - 1 - d;
  csum <<= P.csumShift;
  const cs = new Uint8Array(P.csumLen);
  for (let i = P.csumLen - 1, c = csum; i >= 0; i--, c >>>= 8) cs[i] = c & 0xff;
  digits.push(...base2b(cs, P.lgw, P.len2));

  const tmp: Uint8Array[] = [];
  let steps = 0;
  for (let i = 0; i < P.wotsLen; i++) {
    adrs.setChain(i);
    let x: Uint8Array = sig.slice(i * N, (i + 1) * N);
    const start = digits[i];
    const s = P.w - 1 - digits[i];
    for (let j = start; j < start + s; j++) {
      adrs.setHash(j);
      x = h.thash(adrs, x);
      steps++;
    }
    tmp.push(x);
  }
  const pkAdrs = adrs.clone();
  pkAdrs.setTypeAndClear(WOTS_PK);
  pkAdrs.setKeyPair(adrs.getKeyPair());
  return { pk: h.thash(pkAdrs, concat(...tmp)), steps };
}

/**
 * Verifies an SLH-DSA-SHA2-128s signature with the pure interface (Algorithm 24)
 * and returns the full trace. ctx is the context string ("pqid/v3" for pqid).
 */
export function traceVerify(pk: Uint8Array, msg: Uint8Array, sig: Uint8Array, ctx: Uint8Array): Trace {
  if (ctx.length > 255) return { ok: false, error: 'context longer than 255 bytes' };
  if (pk.length !== P.pkLen) return { ok: false, error: `public key is ${pk.length} bytes, want ${P.pkLen}` };
  if (sig.length !== P.sigLen)
    return { ok: false, error: `signature is ${sig.length} bytes, want ${P.sigLen}` };
  const pkSeed = pk.subarray(0, N);
  const pkRoot = pk.subarray(N);
  const hs = new Hasher(pkSeed);

  // M' = toByte(0, 1) || toByte(|ctx|, 1) || ctx || M
  const mPrime = concat(Uint8Array.of(0, ctx.length), ctx, msg);
  const r = sig.subarray(0, N);
  const sigFors = sig.subarray(N, N + P.forsSigLen);
  const sigHT = sig.subarray(N + P.forsSigLen);

  const dg = hMsg(hs, r, pkSeed, pkRoot, mPrime);
  const md = dg.slice(0, P.mdLen);
  let idxTree = toBig(dg.subarray(P.mdLen, P.mdLen + P.treeLen)) & ((1n << BigInt(P.treeBits)) - 1n);
  let idxLeaf =
    Number(toBig(dg.subarray(P.mdLen + P.treeLen, P.mdLen + P.treeLen + P.leafLen))) &
    ((1 << P.leafBits) - 1);
  const digest: DigestStage = {
    kind: 'digest',
    range: [0, N],
    md,
    idxTree,
    idxLeaf,
    hashes: hs.count,
    out: dg,
  };

  // FORS (Algorithm 17): the core.
  let mark = hs.count;
  const adrs = new Adrs();
  adrs.setTree(idxTree);
  adrs.setTypeAndClear(FORS_TREE);
  adrs.setKeyPair(idxLeaf);
  const indices = base2b(md, P.a, P.k);
  const trees: CoreStage['trees'] = [];
  for (let i = 0; i < P.k; i++) {
    const off = i * (P.a + 1) * N;
    const sk = sigFors.subarray(off, off + N);
    const auth = sigFors.subarray(off + N, off + (P.a + 1) * N);
    adrs.setTreeHeight(0);
    adrs.setTreeIndex(i * (1 << P.a) + indices[i]);
    const leaf = hs.thash(adrs, sk);
    trees.push({ index: indices[i], root: climb(hs, leaf, auth, P.a, indices[i], adrs) });
  }
  const rootsAdrs = adrs.clone();
  rootsAdrs.setTypeAndClear(FORS_ROOTS);
  rootsAdrs.setKeyPair(adrs.getKeyPair());
  const pkFors = hs.thash(rootsAdrs, concat(...trees.map((t) => t.root)));
  const core: CoreStage = {
    kind: 'core',
    range: [N, N + P.forsSigLen],
    trees,
    out: pkFors,
    hashes: hs.count - mark,
  };

  // Hypertree (Algorithm 13): the rings.
  const rings: RingStage[] = [];
  let node: Uint8Array = pkFors;
  for (let j = 0; j < P.d; j++) {
    if (j > 0) {
      idxLeaf = Number(idxTree & ((1n << BigInt(P.hp)) - 1n));
      idxTree >>= BigInt(P.hp);
    }
    mark = hs.count;
    const base = N + P.forsSigLen + j * P.xmssSigLen;
    const x = sigHT.subarray(j * P.xmssSigLen, (j + 1) * P.xmssSigLen);
    const a = new Adrs();
    a.setLayer(j);
    a.setTree(idxTree);
    // xmss_pkFromSig (Algorithm 11)
    a.setTypeAndClear(WOTS_HASH);
    a.setKeyPair(idxLeaf);
    const w = wotsPkFromSig(hs, x.subarray(0, P.wotsLen * N), node, a);
    a.setTypeAndClear(TREE);
    a.setTreeIndex(idxLeaf);
    node = climb(hs, w.pk, x.subarray(P.wotsLen * N), P.hp, idxLeaf, a);
    rings.push({
      kind: 'ring',
      layer: j,
      idxTree,
      idxLeaf,
      wotsRange: [base, base + P.wotsLen * N],
      authRange: [base + P.wotsLen * N, base + P.xmssSigLen],
      chainSteps: w.steps,
      wotsPk: w.pk,
      out: node,
      hashes: hs.count - mark,
    });
  }
  let match = node.length === pkRoot.length;
  for (let i = 0; match && i < node.length; i++) match = node[i] === pkRoot[i];
  return {
    ok: true,
    valid: match,
    digest,
    core,
    rings,
    bark: { kind: 'bark', expected: pkRoot.slice(), computed: node, match },
    totalHashes: hs.count,
  };
}

export type StageName = 'digest' | 'core' | `ring${number}` | 'bark';

/**
 * Where a failing trace first departs from a known-good trace of the same
 * signature. A verifier alone only learns that the bark does not match; with a
 * reference (the valid original), the first stage whose output differs is the
 * ring where the tampered bytes took effect.
 */
export function firstDivergence(t: Trace, ref: Trace): StageName | null {
  if (!t.ok || !ref.ok) return null;
  const same = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((v, i) => v === b[i]);
  if (!same(t.digest.out, ref.digest.out)) return 'digest';
  if (!same(t.core.out, ref.core.out)) return 'core';
  for (let j = 0; j < t.rings.length; j++) if (!same(t.rings[j].out, ref.rings[j].out)) return `ring${j}`;
  if (!t.bark.match) return 'bark';
  return null;
}

/** Which part of the structure a signature byte belongs to. */
export function regionOf(byte: number): StageName {
  if (byte < N) return 'digest';
  if (byte < N + P.forsSigLen) return 'core';
  return `ring${Math.floor((byte - N - P.forsSigLen) / P.xmssSigLen)}`;
}
