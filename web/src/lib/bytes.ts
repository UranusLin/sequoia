// Byte helpers: hex, base64, and decoding of user-pasted values.

export function toHex(b: Uint8Array): string {
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
}

export function fromHex(s: string): Uint8Array {
  const t = s.replace(/\s+/g, '').replace(/^0x/i, '');
  if (t.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(t)) throw new Error('not hex');
  const out = new Uint8Array(t.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(t.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function toB64(b: Uint8Array): string {
  let s = '';
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}

export function fromB64(s: string): Uint8Array {
  const t = s.replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(t) || t.length % 4 !== 0) throw new Error('not base64');
  const bin = atob(t);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export type Encoding = 'hex' | 'base64' | 'utf8';

/** Decodes a pasted value. Hex is tried first (an even-length all-hex string), then base64. */
export function decodeAuto(s: string, allowUtf8 = false): { bytes: Uint8Array; encoding: Encoding } {
  const t = s.trim();
  const compact = t.replace(/\s+/g, '').replace(/^0x/i, '');
  if (compact.length > 0 && compact.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(compact)) {
    return { bytes: fromHex(compact), encoding: 'hex' };
  }
  try {
    return { bytes: fromB64(t), encoding: 'base64' };
  } catch {
    if (allowUtf8) return { bytes: utf8(t), encoding: 'utf8' };
    throw new Error('neither hex nor base64');
  }
}

export const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);
export const fromUtf8 = (b: Uint8Array): string => new TextDecoder().decode(b);

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** Short display form: first and last few hex digits. */
export function shortHex(b: Uint8Array, head = 6, tail = 4): string {
  const h = toHex(b);
  return h.length <= head + tail + 1 ? h : `${h.slice(0, head)}…${h.slice(-tail)}`;
}
