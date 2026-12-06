// One signed call, the way tools/pqsign does it: ask the realm's Digest helper
// for the exact bytes (vm/qeval), decode them, refuse unless every field is
// what the user asked for, sign in the worker, then hand the arguments to the
// relayer. The secret key never leaves the browser.
import { sha256 } from '@noble/hashes/sha2.js';
import { fromB64, toB64, utf8 } from '../lib/bytes';
import { checkMessage, goString, keyPayload, parseMessage, type PqidMessage } from '../lib/message';
import { standaloneId, PARAM_128S } from '../lib/ids';
import type { Realms } from '../chain/config';
import { ChainError, evalInt, evalString, type ChainClient, type RelayResult } from '../chain/types';

export type Signer = {
  pk: Uint8Array;
  sign(msg: Uint8Array): Promise<Uint8Array>;
};

export type Step = 'digest' | 'check' | 'sign' | 'relay' | 'done';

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
};

export const TTL = 100; // blocks, as pqsign's default

export async function signedCall(
  client: ChainClient,
  realms: Realms,
  spec: CallSpec,
  signer: Signer,
  onStep: (s: Step, m?: PqidMessage, c?: CheckContext) => void = () => {},
): Promise<SignedCallResult> {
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
  if (bad.length) throw new ChainError(`refused to sign: ${bad.join('; ')}`);
  onStep('sign', message);
  const sig = await signer.sign(messageBytes);
  onStep('relay', message);
  const relay = await client.relay(spec.realm, spec.func, [
    ...spec.args,
    toB64(sig),
    ...(spec.argsAfter ?? []),
  ]);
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
