// One signed call, the way tools/pqsign does it: solve the relayer's proof of
// work first if the call needs one (Register), then ask the realm's Digest
// helper for the exact bytes (vm/qeval), decode them, refuse unless every
// field is what the user asked for and the nonce, epoch and key agree with
// the registry's read functions, sign in the worker, and hand the arguments
// to the relayer. The proof of work comes first so that the signature's
// short deadline only has to cover signing and submitting, however long a
// slow device takes to solve. The secret key never leaves the browser.
import { sha256 } from '@noble/hashes/sha2.js';
import { equalBytes, fromB64, toB64, utf8 } from '../lib/bytes';
import { checkMessage, goString, keyPayload, parseMessage, type PqidMessage } from '../lib/message';
import { standaloneId, PARAM_128S } from '../lib/ids';
import type { Realms } from '../chain/config';
import {
  ChainError,
  evalInt,
  evalString,
  evalStrings,
  type ChainClient,
  type RelayResult,
} from '../chain/types';
import { workerPow } from '../crypto/signer';
import { checkDifficulty, type PowProgress, type PowSolution } from '../lib/pow';

export type Signer = {
  pk: Uint8Array;
  sign(msg: Uint8Array): Promise<Uint8Array>;
};

export type Step = 'pow' | 'digest' | 'check' | 'sign' | 'relay' | 'done';

/** What the check was made against, shown in the flow log. */
export type CheckContext = { height: number; window: number };

export type SignedCallResult = {
  context: CheckContext;
  message: PqidMessage;
  messageBytes: Uint8Array;
  sig: Uint8Array;
  relay: RelayResult;
};

export type CallSpec = {
  realm: string;
  func: string;
  /** Arguments before the signature, as gnokey -args strings. */
  args: string[];
  /** Digest expression evaluated on `realm` (or digestRealm). */
  digest: string;
  digestRealm?: string;
  action: 'register' | 'authorize';
  /** Caller realm the message must name ('' for the registry's own actions). */
  caller: string;
  id: string;
  deadline: number;
  payload: Uint8Array;
  /** Arguments after the signature. */
  argsAfter?: string[];
  /** The relayer needs a proof of work bound to this public key (Register). */
  powSubject?: string;
};

/**
 * Blocks from the node's height to the signature's deadline. Short on
 * purpose: the deadline is the real bound on a signature obtained through a
 * node that lies consistently (the cross-check below asks the same node), and
 * on how long a signed call can sit with a relayer. 40 blocks is about two
 * minutes at 3 s per block (80 s on the 2 s dev stack); pqsign's default is
 * 100. Enough to sign (about 2.5 s) and submit, or to copy the gnokey command
 * and send it yourself. A proof of work is solved before the deadline is
 * chosen, so it does not eat into these blocks.
 */
export const TTL = 40;

/** Solves proofs of work; the worker in the page, a fake in tests. */
export type PowSolver = (
  token: Uint8Array,
  bits: number,
  onProgress: (p: { tried: number; ms: number }) => void,
  opts?: { signal?: AbortSignal; expiresAt?: number },
) => Promise<{ nonce: string; tried: number; ms: number }>;

/**
 * Asks the relayer for a challenge bound to subject and solves it. A
 * difficulty outside 1-40 bits is refused before any hashing.
 */
export async function solveChallenge(
  client: ChainClient,
  subject: string,
  onProgress: (p: PowProgress) => void,
  powSolver: PowSolver = workerPow,
  signal?: AbortSignal,
): Promise<PowSolution> {
  if (!client.powChallenge) throw new ChainError('this client has no relayer to ask for a challenge');
  const ch = await client.powChallenge(subject);
  const bits = checkDifficulty(ch.difficulty);
  onProgress({ tried: 0, ms: 0, bits });
  const r = await powSolver(fromB64(ch.challenge), bits, (p) => onProgress({ ...p, bits }), {
    signal,
    expiresAt: ch.expiresAt,
  });
  onProgress({ tried: r.tried, ms: r.ms, bits, done: true });
  return { challenge: ch.challenge, nonce: r.nonce };
}

export async function signedCall(
  client: ChainClient,
  realms: Realms,
  spec: CallSpec,
  signer: Signer,
  onStep: (s: Step, m?: PqidMessage, c?: CheckContext, p?: PowProgress) => void = () => {},
  powSolver: PowSolver = workerPow,
  pre: { pow?: PowSolution; signal?: AbortSignal } = {},
): Promise<SignedCallResult> {
  // The proof of work first (unless the caller solved it before choosing
  // the deadline, as useSignedCall does).
  let pow = pre.pow;
  if (!pow && spec.powSubject && client.powChallenge) {
    onStep('pow');
    pow = await solveChallenge(
      client,
      spec.powSubject,
      (p) => onStep('pow', undefined, undefined, p),
      powSolver,
      pre.signal,
    );
  }
  onStep('digest');
  const raw = await client.eval(spec.digestRealm ?? spec.realm, spec.digest);
  const messageBytes = fromB64(evalString(raw));
  const message = parseMessage(messageBytes);
  const context = { height: await client.height(), window: await deadlineWindow(client, realms) };
  onStep('check', message, context);
  const bad = checkMessage(message, {
    chainId: client.chainId,
    pqidPath: realms.pqid,
    action: spec.action,
    caller: spec.caller,
    id: spec.id,
    deadline: spec.deadline,
    payload: spec.payload,
    keyHash: sha256(signer.pk),
    height: context.height,
    window: context.window,
  });
  if (!bad.length) bad.push(...(await crossCheck(client, realms, message)));
  if (bad.length) throw new ChainError(`refused to sign: ${bad.join('; ')}`);
  onStep('sign', message);
  const sig = await signer.sign(messageBytes);
  onStep('relay', message);
  const relay = await client.relay(
    spec.realm,
    spec.func,
    [...spec.args, toB64(sig), ...(spec.argsAfter ?? [])],
    pow,
  );
  onStep('done', message);
  return { context, message, messageBytes, sig, relay };
}

const windows = new WeakMap<ChainClient, number>();

/** pqid.DeadlineWindow(), read from the realm once per client. */
export async function deadlineWindow(client: ChainClient, realms: Realms): Promise<number> {
  const known = windows.get(client);
  if (known != null) return known;
  const w = evalInt(await client.eval(realms.pqid, 'DeadlineWindow()'));
  windows.set(client, w);
  return w;
}

/**
 * Asks the registry's read functions whether the nonce, epoch and key in a
 * Digest helper's bytes are the current ones (as tools/pqsign does). A node
 * that returns a future nonce would otherwise get a signature that becomes
 * usable only later. It is the same node, so one that lies consistently is
 * not caught; the short deadline bounds what such a signature can do.
 */
export async function crossCheck(client: ChainClient, realms: Realms, m: PqidMessage): Promise<string[]> {
  const bad: string[] = [];
  const id = goString(m.id);
  if (m.action === 'register' || m.action === 'bind') {
    if (m.epoch !== 0n || m.nonce !== 0n)
      bad.push(
        `registry: a ${m.action} message has epoch 0 and nonce 0, the realm returned ${m.epoch} and ${m.nonce}`,
      );
    const st = evalString(await client.eval(realms.pqid, `Status(${id})`));
    if (st !== 'none') bad.push(`registry: pqid.Status says ${JSON.stringify(st)}, not a new identity`);
    return bad;
  }
  const epoch = BigInt(evalInt(await client.eval(realms.pqid, `EpochOf(${id})`)));
  if (m.epoch !== epoch) bad.push(`registry: the message names epoch ${m.epoch}, pqid.EpochOf says ${epoch}`);
  const nonceExpr =
    m.action === 'authorize' ? `RealmNonceOf(${id}, ${goString(m.caller)})` : `NonceOf(${id})`;
  const nonce = BigInt(evalInt(await client.eval(realms.pqid, nonceExpr)));
  if (m.nonce !== nonce)
    bad.push(`registry: the message names nonce ${m.nonce}, pqid.${nonceExpr} says ${nonce}`);
  const [, pkB64] = evalStrings(await client.eval(realms.pqid, `KeyOf(${id})`));
  if (!pkB64 || !equalBytes(sha256(fromB64(pkB64)), m.keyHash))
    bad.push('registry: the message names another key than pqid.KeyOf');
  return bad;
}

/**
 * pqboard.Post refuses a second post from an identity within 10 blocks. Read
 * pqboard.NextPostAt first, so that a post too early is refused here, before a
 * 2.5 s signature and a relayed call the realm would refuse. The realm
 * refuses while runtime.ChainHeight() < NextPostAt. The relayer simulates the
 * call before it broadcasts, and a node's simulation runs at its latest
 * committed height, not at the next block's: so the page compares the height
 * the node reports as it is. That refuses one block earlier than the realm
 * itself would in a block, and never lets through a post the relayer's
 * simulation refuses.
 */
export async function checkPostCooldown(client: ChainClient, realms: Realms, id: string): Promise<void> {
  const next = evalInt(await client.eval(realms.pqboard, `NextPostAt(${goString(id)})`));
  const height = await client.height();
  if (height < next)
    throw new ChainError(
      `pqboard: cooldown; ${id} may post again at height ${next} (the chain is at height ${height}). Checked before signing: nothing was signed or sent.`,
    );
}

export async function deadlineFromNow(client: ChainClient): Promise<number> {
  return (await client.height()) + TTL;
}

// ---- The calls the plates make ----

export function registerSpec(realms: Realms, pk: Uint8Array, deadline: number): CallSpec {
  const pkB64 = toB64(pk);
  return {
    realm: realms.pqid,
    func: 'Register',
    args: [PARAM_128S, pkB64, String(deadline)],
    digest: `DigestRegister(${goString(PARAM_128S)}, ${goString(pkB64)}, ${deadline})`,
    action: 'register',
    caller: '',
    id: standaloneId(PARAM_128S, pk),
    deadline,
    payload: keyPayload(PARAM_128S, pk),
    powSubject: pkB64,
  };
}

export function postSpec(realms: Realms, id: string, text: string, deadline: number): CallSpec {
  return {
    realm: realms.pqboard,
    func: 'Post',
    args: [id, text, String(deadline)],
    digest: `DigestPost(${goString(id)}, ${goString(text)}, ${deadline})`,
    action: 'authorize',
    caller: realms.pqboard,
    id,
    deadline,
    payload: utf8(`post|${text}`),
  };
}

export function withdrawSpec(
  realms: Realms,
  id: string,
  to: string,
  amount: number,
  deadline: number,
): CallSpec {
  return {
    realm: realms.pqvault,
    func: 'Withdraw',
    args: [id, to, String(amount), String(deadline)],
    digest: `DigestWithdraw(${goString(id)}, ${goString(to)}, ${amount}, ${deadline})`,
    action: 'authorize',
    caller: realms.pqvault,
    id,
    deadline,
    payload: utf8(`withdraw|${to}|${amount}ugnot`),
  };
}

export function attestSpec(
  realms: Realms,
  id: string,
  hash: string,
  note: string,
  deadline: number,
): CallSpec {
  return {
    realm: realms.pqnotary,
    func: 'Attest',
    args: [id, hash, note, String(deadline)],
    digest: `DigestAttest(${goString(id)}, ${goString(hash)}, ${goString(note)}, ${deadline})`,
    action: 'authorize',
    caller: realms.pqnotary,
    id,
    deadline,
    payload: utf8(`attest|${hash}|${note}`),
  };
}

export function approveSpec(
  realms: Realms,
  council: number,
  proposal: number,
  text: string,
  id: string,
  deadline: number,
): CallSpec {
  return {
    realm: realms.pqcouncil,
    func: 'Approve',
    args: [String(council), String(proposal), id, String(deadline)],
    digest: `DigestApprove(${council}, ${proposal}, ${goString(id)}, ${deadline})`,
    action: 'authorize',
    caller: realms.pqcouncil,
    id,
    deadline,
    payload: utf8(`approve|${council}|${proposal}|${text}`),
  };
}

export function proposeSpec(
  realms: Realms,
  council: number,
  id: string,
  text: string,
  deadline: number,
): CallSpec {
  return {
    realm: realms.pqcouncil,
    func: 'Propose',
    args: [String(council), id, text, String(deadline)],
    digest: `DigestPropose(${council}, ${goString(id)}, ${goString(text)}, ${deadline})`,
    action: 'authorize',
    caller: realms.pqcouncil,
    id,
    deadline,
    payload: utf8(`propose|${council}|${text}`),
  };
}

export function setMessageSpec(realms: Realms, adminId: string, msg: string, deadline: number): CallSpec {
  return {
    realm: realms.pqconfig,
    func: 'SetMessage',
    args: [msg, String(deadline)],
    digest: `DigestSetMessage(${goString(msg)}, ${deadline})`,
    action: 'authorize',
    caller: realms.pqconfig,
    id: adminId,
    deadline,
    payload: utf8(`admin|config|set-message|${msg}`), // pqadmin: admin|<role>|<action>; pqconfig.Role = "config"
  };
}
