// MockChain: an in-memory, deterministic stand-in for the realms, used by the
// tests and by the clearly labelled offline preview. It is a simulator: it
// implements the realms' checks (signatures are really verified with
// @noble/post-quantum) but nothing here is a chain, and every result it
// returns carries preview: true. It is the only place in the site that encodes
// the pqid message; that encoder is pinned to the repo fixtures in the tests.
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { fromB64, toB64, toHex, utf8 } from '../lib/bytes';
import { PQID_CONTEXT, keyPayload } from '../lib/message';
import { encodeMessage } from '../lib/encode';
import { keyId, shortId, standaloneId, PARAM_128S } from '../lib/ids';
import { defaultRealms, type Realms } from './config';
import { ChainError, type ChainClient, type RelayResult, type TxStatus } from './types';
import type { PowSolution } from '../lib/pow';

/** Gas recorded for each call in docs/e2e-gnodev.md (one gnodev run at 7bc29ea, Gno v1.8.1). */
export const RECORDED_GAS: Record<string, number> = {
  Register: 52_588_450,
  Post: 56_691_362,
  Withdraw: 56_736_859,
  Attest: 55_364_579,
  Propose: 55_999_473,
  Approve: 57_416_466,
  SetMessage: 54_842_203,
  OfferAdmin: 56_727_898,
  AcceptAdmin: 57_217_948,
  NewCouncil: 8_242_977,
};

type Identity = {
  param: string;
  pk: Uint8Array;
  status: 'active' | 'revoked';
  epoch: bigint; // rotations so far; the preview never rotates
  registryNonce: bigint;
  realmNonces: Map<string, bigint>;
};

/** As pqboard keeps them: what pqid verified (nonce, epoch, key) and the deadline, so PostMessage can rebuild the bytes. */
type Post = {
  id: string;
  key: string;
  height: number;
  text: string;
  nonce: bigint;
  epoch: bigint;
  deadline: number;
  pk: Uint8Array;
};
type Authorized = { key: string; nonce: bigint; epoch: bigint; pk: Uint8Array };
type Attestation = { id: string; key: string; height: number; hash: string; note: string };
type Council = { members: string[]; threshold: number };
type Proposal = { council: number; text: string; approvals: Map<string, string>; passedAt: number };

type Value = string | number;

const COOLDOWN = 10;
const MAX_DEADLINE_WINDOW = 28_800; // pqid.MaxDeadlineWindow
const ADDR = /^g1[02-9ac-hj-np-z]{38}$/;

/** Parses `Func(arg, ...)` with Go string literals and integers. */
export function parseCall(expr: string): { fn: string; args: Value[] } {
  const m = /^\s*([A-Za-z_]\w*)\s*\(([\s\S]*)\)\s*$/.exec(expr);
  if (!m) throw new ChainError(`preview cannot evaluate ${expr}`);
  const args: Value[] = [];
  const s = m[2];
  let i = 0;
  while (i < s.length) {
    while (s[i] === ' ' || s[i] === ',') i++;
    if (i >= s.length) break;
    if (s[i] === '"') {
      let j = i + 1;
      while (j < s.length && s[j] !== '"') j += s[j] === '\\' ? 2 : 1;
      args.push(JSON.parse(s.slice(i, j + 1)) as string);
      i = j + 1;
    } else {
      const n = /^-?\d+/.exec(s.slice(i));
      if (!n) throw new ChainError(`preview cannot parse argument at ${s.slice(i, i + 20)}`);
      args.push(Number(n[0]));
      i += n[0].length;
    }
  }
  return { fn: m[1], args };
}

const str = (v: Value | undefined): string => {
  if (typeof v !== 'string') throw new ChainError('expected a string argument');
  return v;
};
const int = (v: Value | string | undefined): number => {
  const n = typeof v === 'number' ? v : Number(v);
  if (!Number.isSafeInteger(n)) throw new ChainError(`expected an integer, got ${String(v)}`);
  return n;
};
const q = (s: string) => `(${JSON.stringify(s)} string)`;

function checkText(what: string, text: string, max: number, allowEmpty = false) {
  const n = utf8(text).length;
  if ((!allowEmpty && n === 0) || n > max)
    throw new ChainError(`${what} must be 1 to ${max} bytes of valid UTF-8`);
  for (const ch of text) {
    const c = ch.codePointAt(0)!;
    if (c < 0x20 || c === 0x7f)
      throw new ChainError(`${what} must not contain control characters or line breaks`);
  }
}

export class MockChain implements ChainClient {
  readonly kind = 'mock' as const;
  readonly label = 'offline preview';
  private h: number;
  private ids = new Map<string, Identity>();
  private posts: Post[] = [];
  private lastPost = new Map<string, number>();
  private balances = new Map<string, number>();
  private attestations: Attestation[] = [];
  private councils: Council[] = [];
  private proposals: Proposal[] = [];
  private admin = '';
  private pendingAdmin = '';
  private offers = 0; // pqadmin offer sequence numbers, never reused
  private message = '';
  private txs = new Map<string, TxStatus>();
  /** Every relayed call the simulated realms accepted, in order (the preview's tests count them). */
  readonly relays: { func: string; args: string[] }[] = [];
  /** Test-only faults, armed by the offline preview's browser test (see chain/index.ts). */
  private faults: { fn: string; result: string | null }[] = [];
  private holds: { func: string; gate: Promise<void>; open: () => void }[] = [];

  constructor(
    readonly chainId = 'dev',
    readonly realms: Realms = defaultRealms,
    startHeight = 1,
  ) {
    this.h = startHeight;
  }

  async height() {
    return this.h;
  }

  // ---- Preview-only setup (not part of ChainClient) ----

  /** Deposit needs -send coins, which the relayer API cannot carry; the preview credits it directly. */
  previewDeposit(id: string, amount: number) {
    this.mustActive(id);
    this.balances.set(id, (this.balances.get(id) ?? 0) + amount);
  }
  /** On chain, pqconfig's first admin is set once by the deployer's Init; the preview sets it here. */
  previewSetAdmin(id: string) {
    this.admin = id;
    this.pendingAdmin = '';
  }
  previewAdvance(blocks: number) {
    this.h += blocks;
  }

  // ---- ChainClient ----

  async render(realm: string, path: string): Promise<string> {
    const r = this.realms;
    if (realm === r.pqboard) {
      const rows = this.posts
        .map(
          (p, n) =>
            `| ${p.height} | [${shortId(p.id)}](/r/slhgno/pqid:${p.id}) | \`${p.key}\` | ${escapeCell(p.text)} | ${n} |`,
        )
        .reverse();
      return `# pqboard: posts signed with post-quantum keys\n\n${rows.length ? '| height | author (abbreviated; the link has the full ID) | key ID | text | post |\n|---|---|---|---|---|\n' + rows.join('\n') : 'No posts here.'}\n`;
    }
    if (realm === r.pqid && path.startsWith(':')) {
      const id = path.slice(1);
      const rec = this.ids.get(id);
      if (!rec) return `# pqid\n\nNo identity ${id}.\n`;
      const nonces = [...rec.realmNonces].map(([k, v]) => `| ${k} | ${v} |`).join('\n');
      return `# ${id}\n\n| | |\n|---|---|\n| status | ${rec.status} |\n| key ID | \`${keyId(rec.pk)}\` |\n\n| realm | next nonce |\n|---|---|\n${nonces}\n`;
    }
    if (realm === r.pqnotary && path.startsWith('hash/')) {
      const hash = path.slice(5);
      const rows = this.attestations
        .filter((a) => a.hash === hash)
        .map(
          (a) =>
            `| ${a.height} | [${shortId(a.id)}](/r/slhgno/pqnotary:id/${a.id}) | \`${a.key}\` | [${a.hash.slice(0, 16)}...](/r/slhgno/pqnotary:hash/${a.hash}) | ${escapeCell(a.note)} |`,
        );
      return `# Document ${hash}\n\n${rows.length ? '| height | identity (abbreviated; the link has the full ID) | key ID | document | note |\n|---|---|---|---|---|\n' + rows.join('\n') : 'No attestations here.'}\n`;
    }
    if (realm === r.pqconfig) {
      return `# pqconfig\n\n| | |\n|---|---|\n| admin (full ID) | \`${this.admin}\` |\n| pending admin (full ID) | \`${this.pendingAdmin}\` |\n| message | ${escapeCell(this.message)} |\n`;
    }
    return `# ${realm}\n\n(The preview renders only pqboard, pqid identity pages and pqconfig.)\n`;
  }

  /**
   * Test only: the next eval of `fn` (e.g. "Status") fails as an unreachable node would (result null), or
   * returns `result` as a node with stale state would. Each armed fault is used once.
   */
  testFailEval(fn: string, result: string | null = null) {
    this.faults.push({ fn, result });
  }
  /** Test only: relays of `func` wait until testReleaseRelays(), as a slow block would. */
  testHoldRelay(func: string) {
    let open = () => {};
    const gate = new Promise<void>((res) => (open = res));
    this.holds.push({ func, gate, open });
  }
  testReleaseRelays() {
    for (const h of this.holds.splice(0)) h.open();
  }

  async eval(realm: string, expr: string): Promise<string> {
    const { fn, args } = parseCall(expr);
    const fault = this.faults.findIndex((f) => f.fn === fn);
    if (fault >= 0) {
      const [f] = this.faults.splice(fault, 1);
      if (f.result == null) throw new ChainError(`preview: ${fn} failed (a fault armed by a test)`);
      return f.result;
    }
    const r = this.realms;
    const key = `${realm}.${fn}`;
    switch (key) {
      case `${r.pqid}.StandaloneID`:
        return q(standaloneId(str(args[0]), fromB64(str(args[1]))));
      case `${r.pqid}.DeadlineWindow`:
        return `(${MAX_DEADLINE_WINDOW} int64)`;
      case `${r.pqid}.EpochOf`:
        return `(${this.ids.get(str(args[0]))?.epoch ?? 0n} uint64)`;
      case `${r.pqid}.KeyOf`: {
        const rec = this.ids.get(str(args[0]));
        return rec ? `${q(rec.param)}\n${q(toB64(rec.pk))}` : `${q('')}\n${q('')}`;
      }
      case `${r.pqid}.Status`: {
        const rec = this.ids.get(str(args[0]));
        return q(rec ? rec.status : 'none');
      }
      case `${r.pqid}.DigestRegister`: {
        const param = str(args[0]);
        const pk = fromB64(str(args[1]));
        this.checkKey(param, pk);
        const deadline = int(args[2]);
        this.checkDeadline(deadline);
        const id = standaloneId(param, pk);
        if (this.ids.has(id)) throw new ChainError(`pqid: ${id} already exists`);
        return q(this.msg('register', '', id, 0n, sha256(pk), 0n, deadline, keyPayload(param, pk)));
      }
      case `${r.pqid}.DigestAuthorize`:
        return q(this.digestAuthorize(str(args[0]), str(args[1]), int(args[2]), str(args[3])));
      case `${r.pqid}.RealmNonceOf`:
        return `(${this.ids.get(str(args[0]))?.realmNonces.get(str(args[1])) ?? 0n} uint64)`;
      case `${r.pqid}.NonceOf`:
        return `(${this.ids.get(str(args[0]))?.registryNonce ?? 0n} uint64)`;
      case `${r.pqid}.KeyAt`: {
        // The preview never rotates: epoch 0 is the only key.
        const rec = this.ids.get(str(args[0]));
        if (!rec || BigInt(int(args[1])) !== rec.epoch) return `${q('')}\n${q('')}\n(0 int64)`;
        return `${q(rec.param)}\n${q(toB64(rec.pk))}\n(1 int64)`;
      }
      case `${r.pqboard}.PostCount`:
        return `(${this.posts.length} int)`;
      case `${r.pqboard}.PostMessage`: {
        const p = this.posts[int(args[0])];
        if (!p) throw new ChainError(`pqboard: no post ${int(args[0])}`);
        return q(
          this.msg(
            'authorize',
            r.pqboard,
            p.id,
            p.epoch,
            sha256(p.pk),
            p.nonce,
            p.deadline,
            utf8(`post|${p.text}`),
          ),
        );
      }
      case `${r.pqboard}.DigestPost`:
        return q(this.digestAuthorize(r.pqboard, str(args[0]), int(args[2]), postPayload(str(args[1]))));
      case `${r.pqboard}.NextPostAt`: {
        const last = this.lastPost.get(str(args[0]));
        return `(${last === undefined ? 0 : last + COOLDOWN} int64)`;
      }
      case `${r.pqvault}.DigestWithdraw`:
        return q(
          this.digestAuthorize(
            r.pqvault,
            str(args[0]),
            int(args[3]),
            withdrawPayload(str(args[1]), int(args[2])),
          ),
        );
      case `${r.pqvault}.BalanceOf`:
        return `(${this.balances.get(str(args[0])) ?? 0} int64)`;
      case `${r.pqnotary}.DigestAttest`:
        return q(
          this.digestAuthorize(
            r.pqnotary,
            str(args[0]),
            int(args[3]),
            attestPayload(str(args[1]), str(args[2])),
          ),
        );
      case `${r.pqcouncil}.DigestPropose`: {
        const c = int(args[0]);
        if (!this.councils[c]) throw new ChainError(`pqcouncil: no council ${c}`);
        checkText('pqcouncil: text', str(args[2]), 280);
        return q(
          this.digestAuthorize(r.pqcouncil, str(args[1]), int(args[3]), `propose|${c}|${str(args[2])}`),
        );
      }
      case `${r.pqcouncil}.DigestApprove`: {
        const [c, p] = [int(args[0]), int(args[1])];
        const pr = this.mustProposal(c, p);
        return q(
          this.digestAuthorize(r.pqcouncil, str(args[2]), int(args[3]), `approve|${c}|${p}|${pr.text}`),
        );
      }
      case `${r.pqconfig}.DigestSetMessage`:
        return q(
          this.digestAuthorize(
            r.pqconfig,
            this.admin,
            int(args[1]),
            `admin|config|${setAction(str(args[0]))}`,
          ),
        );
      case `${r.pqconfig}.DigestOfferAdmin`:
        return q(
          this.digestAuthorize(r.pqconfig, this.admin, int(args[1]), `admin-offer|config|${str(args[0])}`),
        );
      case `${r.pqconfig}.DigestAcceptAdmin`:
        if (!this.pendingAdmin) throw new ChainError('pqconfig: no pending offer');
        return q(
          this.digestAuthorize(
            r.pqconfig,
            this.pendingAdmin,
            int(args[0]),
            `admin-accept|config|${this.admin}|${this.offers}`,
          ),
        );
      case `${r.pqconfig}.Message`:
        return q(this.message);
    }
    throw new ChainError(`preview does not implement ${key}`);
  }

  /** The preview has no relayer, so a proof of work is neither asked for nor checked. */
  async relay(realm: string, func: string, args: string[], _pow?: PowSolution): Promise<RelayResult> {
    void _pow;
    const hold = this.holds.find((h) => h.func === func);
    if (hold) await hold.gate;
    const r = this.realms;
    const key = `${realm}.${func}`;
    try {
      switch (key) {
        case `${r.pqid}.Register`: {
          const [param, pkB64, dl, sig] = args;
          const pk = fromB64(pkB64);
          this.checkKey(param, pk);
          const deadline = int(dl);
          this.checkDeadline(deadline);
          const id = standaloneId(param, pk);
          if (this.ids.has(id)) throw new ChainError(`pqid: ${id} already exists`);
          const m = encodeMessage(
            this.chainId,
            r.pqid,
            'register',
            '',
            id,
            0n,
            sha256(pk),
            0n,
            BigInt(deadline),
            keyPayload(param, pk),
          );
          this.verify(pk, m, sig, 'pqid: invalid proof of possession');
          this.ids.set(id, {
            param,
            pk,
            status: 'active',
            epoch: 0n,
            registryNonce: 0n,
            realmNonces: new Map(),
          });
          break;
        }
        case `${r.pqboard}.Post`: {
          const [id, text, dl, sig] = args;
          const payload = postPayload(text);
          const next = (this.lastPost.get(id) ?? -Infinity) + COOLDOWN;
          if (this.h < next)
            throw new ChainError(`pqboard: cooldown; ${id} may post again at height ${next}`);
          const a = this.authorize(r.pqboard, id, int(dl), payload, sig);
          this.posts.push({
            id,
            key: a.key,
            height: this.h,
            text,
            nonce: a.nonce,
            epoch: a.epoch,
            deadline: int(dl),
            pk: a.pk,
          });
          this.lastPost.set(id, this.h);
          break;
        }
        case `${r.pqvault}.Withdraw`: {
          const [id, to, amt, dl, sig] = args;
          const amount = int(amt);
          const payload = withdrawPayload(to, amount);
          const bal = this.balances.get(id) ?? 0;
          if (amount > bal) throw new ChainError(`pqvault: balance of ${id} is ${bal}ugnot`);
          this.authorize(r.pqvault, id, int(dl), payload, sig);
          this.balances.set(id, bal - amount);
          break;
        }
        case `${r.pqnotary}.Attest`: {
          const [id, hash, note, dl, sig] = args;
          const { key } = this.authorize(r.pqnotary, id, int(dl), attestPayload(hash, note), sig);
          this.attestations.push({ id, key, height: this.h, hash, note });
          break;
        }
        case `${r.pqcouncil}.NewCouncil`: {
          const members = args[0].split(',').map((s) => s.trim());
          const threshold = int(args[1]);
          if (new Set(members).size !== members.length) throw new ChainError('pqcouncil: duplicate member');
          if (members.length > 20) throw new ChainError('pqcouncil: at most 20 members');
          for (const m of members) this.mustActive(m);
          if (threshold < 1 || threshold > members.length)
            throw new ChainError('pqcouncil: threshold out of range');
          this.councils.push({ members, threshold });
          return this.commit(func, args, { returned: this.councils.length - 1 });
        }
        case `${r.pqcouncil}.Propose`: {
          // Signed by a member; proposing counts as that member's approval.
          const [cs, id, text, dl, sig] = args;
          const c = int(cs);
          const cl = this.councils[c];
          if (!cl) throw new ChainError(`pqcouncil: no council ${c}`);
          checkText('pqcouncil: text', text, 280);
          if (!cl.members.includes(id))
            throw new ChainError(`pqcouncil: "${id}" is not a member of council ${c}`);
          const { key } = this.authorize(r.pqcouncil, id, int(dl), `propose|${c}|${text}`, sig);
          const pr: Proposal = { council: c, text, approvals: new Map([[id, key]]), passedAt: 0 };
          if (pr.approvals.size >= cl.threshold) pr.passedAt = this.h;
          this.proposals.push(pr);
          return this.commit(func, args, { returned: this.proposals.length - 1 });
        }
        case `${r.pqcouncil}.Approve`: {
          const [cs, ps, id, dl, sig] = args;
          const [c, p] = [int(cs), int(ps)];
          const pr = this.mustProposal(c, p);
          const cl = this.councils[c];
          if (!cl.members.includes(id))
            throw new ChainError(`pqcouncil: "${id}" is not a member of council ${c}`);
          if (pr.passedAt) throw new ChainError('pqcouncil: proposal already passed');
          if (pr.approvals.has(id)) throw new ChainError(`pqcouncil: ${id} already approved`);
          const { key } = this.authorize(r.pqcouncil, id, int(dl), `approve|${c}|${p}|${pr.text}`, sig);
          pr.approvals.set(id, key);
          if (pr.approvals.size >= cl.threshold) pr.passedAt = this.h;
          break;
        }
        case `${r.pqconfig}.SetMessage`: {
          const [msg, dl, sig] = args;
          this.authorize(r.pqconfig, this.admin, int(dl), `admin|config|${setAction(msg)}`, sig);
          this.message = msg;
          break;
        }
        case `${r.pqconfig}.OfferAdmin`: {
          const [newId, dl, sig] = args;
          this.authorize(r.pqconfig, this.admin, int(dl), `admin-offer|config|${newId}`, sig);
          this.pendingAdmin = newId;
          this.offers++;
          break;
        }
        case `${r.pqconfig}.AcceptAdmin`: {
          const [dl, sig] = args;
          if (!this.pendingAdmin) throw new ChainError('pqconfig: no pending offer');
          this.authorize(
            r.pqconfig,
            this.pendingAdmin,
            int(dl),
            `admin-accept|config|${this.admin}|${this.offers}`,
            sig,
          );
          this.admin = this.pendingAdmin;
          this.pendingAdmin = '';
          break;
        }
        default:
          throw new ChainError(`preview does not implement ${key}`);
      }
    } catch (e) {
      // A failed transaction still lands in a block and changes nothing (every
      // check runs before any write), as on chain.
      this.h++;
      throw e;
    }
    return this.commit(func, args);
  }

  async txStatus(hash: string): Promise<TxStatus> {
    return this.txs.get(hash) ?? { state: 'unknown', detail: 'no such preview transaction' };
  }

  // ---- Queries the UI uses in the preview ----

  proposal(c: number, p: number) {
    const pr = this.mustProposal(c, p);
    return { text: pr.text, approvals: [...pr.approvals.keys()], passedAt: pr.passedAt, ...this.councils[c] };
  }
  configState() {
    return { admin: this.admin, pending: this.pendingAdmin, message: this.message };
  }
  attestationsOf(hash: string) {
    return this.attestations.filter((a) => a.hash === hash);
  }

  // ---- internals ----

  private commit(func: string, args: string[], extra: { returned?: number } = {}): RelayResult {
    const height = this.h++;
    this.relays.push({ func, args: [...args] });
    const hash = toHex(sha256(utf8(`${this.chainId}|${height}|${func}|${args.join('|')}`))).toUpperCase();
    const gas = RECORDED_GAS[func] ?? null;
    this.txs.set(hash, { state: 'committed', height, gasUsed: gas });
    return {
      hash,
      height,
      gasUsed: gas,
      preview: true,
      gasNote:
        gas == null
          ? 'no figure is recorded for this call'
          : 'the figure docs/e2e-gnodev.md records for this call, not measured here',
      ...extra,
    };
  }

  private msg(
    action: string,
    caller: string,
    id: string,
    epoch: bigint,
    keyHash: Uint8Array,
    nonce: bigint,
    deadline: number,
    payload: Uint8Array,
  ) {
    return toB64(
      encodeMessage(
        this.chainId,
        this.realms.pqid,
        action,
        caller,
        id,
        epoch,
        keyHash,
        nonce,
        BigInt(deadline),
        payload,
      ),
    );
  }

  private digestAuthorize(caller: string, id: string, deadline: number, payload: string): string {
    if (utf8(payload).length > 1024) throw new ChainError('pqid: payload longer than 1024 bytes');
    const rec = this.mustActive(id);
    this.checkDeadline(deadline);
    return this.msg(
      'authorize',
      caller,
      id,
      rec.epoch,
      sha256(rec.pk),
      rec.realmNonces.get(caller) ?? 0n,
      deadline,
      utf8(payload),
    );
  }

  private authorize(
    caller: string,
    id: string,
    deadline: number,
    payload: string,
    sigB64: string,
  ): Authorized {
    const rec = this.mustActive(id);
    this.checkDeadline(deadline);
    const nonce = rec.realmNonces.get(caller) ?? 0n;
    const m = encodeMessage(
      this.chainId,
      this.realms.pqid,
      'authorize',
      caller,
      id,
      rec.epoch,
      sha256(rec.pk),
      nonce,
      BigInt(deadline),
      utf8(payload),
    );
    this.verify(rec.pk, m, sigB64, `pqid: invalid signature for ${caller}`);
    rec.realmNonces.set(caller, nonce + 1n);
    return { key: keyId(rec.pk), nonce, epoch: rec.epoch, pk: rec.pk };
  }

  private verify(pk: Uint8Array, m: Uint8Array, sigB64: string, err: string) {
    let sig: Uint8Array;
    try {
      sig = fromB64(sigB64);
    } catch {
      throw new ChainError('signature is not valid base64');
    }
    if (sig.length !== 7856)
      throw new ChainError('pqid: signature length does not match parameter set ' + PARAM_128S);
    if (!slh_dsa_sha2_128s.verify(sig, m, pk, { context: utf8(PQID_CONTEXT) })) throw new ChainError(err);
  }

  private checkKey(param: string, pk: Uint8Array) {
    if (param !== PARAM_128S) throw new ChainError(`preview supports only ${PARAM_128S}`);
    if (pk.length !== 32) throw new ChainError('pqid: public key must be 32 bytes');
  }

  private checkDeadline(deadline: number) {
    if (deadline < this.h)
      throw new ChainError(`pqid: signature expired (deadline ${deadline}, height ${this.h})`);
    if (deadline - this.h > MAX_DEADLINE_WINDOW) {
      throw new ChainError(`pqid: deadline more than ${MAX_DEADLINE_WINDOW} blocks after height ${this.h}`);
    }
  }

  private mustActive(id: string): Identity {
    const rec = this.ids.get(id);
    if (!rec) throw new ChainError(`pqid: unknown identity ${JSON.stringify(id)}`);
    if (rec.status !== 'active') throw new ChainError(`pqid: identity ${id} is revoked`);
    return rec;
  }

  private mustProposal(c: number, p: number): Proposal {
    const pr = this.proposals[p];
    if (!pr || pr.council !== c) throw new ChainError(`pqcouncil: no proposal ${p} in council ${c}`);
    return pr;
  }
}

function postPayload(text: string) {
  checkText('pqboard: text', text, 280);
  return `post|${text}`;
}
function withdrawPayload(to: string, amount: number) {
  if (!ADDR.test(to)) throw new ChainError('pqvault: invalid recipient address');
  if (amount <= 0) throw new ChainError('pqvault: amount must be positive');
  return `withdraw|${to}|${amount}ugnot`;
}
function attestPayload(hash: string, note: string) {
  if (!/^[0-9a-f]{64}$/.test(hash))
    throw new ChainError('pqnotary: document hash must be 64 lower-case hex digits (SHA-256)');
  checkText('pqnotary: note', note, 140, true);
  return `attest|${hash}|${note}`;
}
function setAction(msg: string) {
  if (utf8(msg).length > 140 || /[\r\n]/.test(msg))
    throw new ChainError('pqconfig: message must be one line of at most 140 bytes');
  return `set-message|${msg}`;
}
/** As sanitize.TableCell: markdown.EscapeInline (a backslash before each special character), then \| . */
function escapeCell(s: string) {
  return s.replace(/[\\*_[\]()~>\-+.!`#<&|]/g, (c) => '\\' + c);
}
