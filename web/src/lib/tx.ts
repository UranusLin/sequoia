// Reads the MsgCall messages out of a transaction as the node's `block` RPC
// returns it (amino binary, protobuf wire format). Only what re-verifying a
// post needs: the realm path, the function and the string arguments.
//
//   Tx      { 1: msgs (Any, repeated), 2: fee, 3: signatures, 4: memo }
//   Any     { 1: type_url, 2: value }
//   MsgCall { 1: caller, 2: send, 3: max_deposit, 4: pkg_path, 5: func, 6: args (repeated) }

export type MsgCall = { caller: string; pkgPath: string; func: string; args: string[] };

type Field = { n: number; wire: number; bytes?: Uint8Array };

function* fields(b: Uint8Array): Generator<Field> {
  let o = 0;
  const varint = (): number => {
    let v = 0;
    let mul = 1;
    for (;;) {
      if (o >= b.length) throw new Error('truncated varint');
      const x = b[o++];
      v += (x & 0x7f) * mul;
      if (!(x & 0x80)) return v;
      mul *= 128;
      if (mul > 2 ** 63) throw new Error('varint too long');
    }
  };
  while (o < b.length) {
    const key = varint();
    const n = Math.floor(key / 8);
    const wire = key % 8;
    if (wire === 0) varint();
    else if (wire === 1) o += 8;
    else if (wire === 5) o += 4;
    else if (wire === 2) {
      const len = varint();
      if (o + len > b.length) throw new Error('truncated field');
      yield { n, wire, bytes: b.subarray(o, o + len) };
      o += len;
      continue;
    } else throw new Error(`unsupported wire type ${wire}`);
    if (o > b.length) throw new Error('truncated field');
    yield { n, wire };
  }
}

const text = (b: Uint8Array) => new TextDecoder('utf-8', { fatal: true }).decode(b);

/** The MsgCall messages of one transaction; other message types are skipped. */
export function msgCalls(tx: Uint8Array): MsgCall[] {
  const out: MsgCall[] = [];
  for (const f of fields(tx)) {
    if (f.n !== 1 || !f.bytes) continue;
    let type = '';
    let value: Uint8Array | undefined;
    for (const a of fields(f.bytes)) {
      if (a.n === 1 && a.bytes) type = text(a.bytes);
      if (a.n === 2 && a.bytes) value = a.bytes;
    }
    if (type !== '/vm.m_call' || !value) continue;
    const m: MsgCall = { caller: '', pkgPath: '', func: '', args: [] };
    for (const c of fields(value)) {
      if (!c.bytes) continue;
      if (c.n === 1) m.caller = text(c.bytes);
      else if (c.n === 4) m.pkgPath = text(c.bytes);
      else if (c.n === 5) m.func = text(c.bytes);
      else if (c.n === 6) m.args.push(text(c.bytes));
    }
    out.push(m);
  }
  return out;
}
