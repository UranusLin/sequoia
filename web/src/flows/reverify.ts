// Re-verifies a post already on the board, in the page, without encoding
// anything: pqboard keeps, with each post, the nonce, epoch and key ID that
// pqid verified and the deadline, and pqboard.PostMessage(n) rebuilds the
// exact signed bytes from them (through pqid.AuthorizedMessage). pqid.KeyAt
// gives the key the identity held at that epoch, so this works after the
// identity has rotated. The signature itself is not stored on chain; it is in
// the post's transaction, in the block at the post's height.
//
// The page then checks that the rebuilt message says what the board row and
// the transaction say (identity, realm, text, deadline, key), and verifies.
import { sha256 } from '@noble/hashes/sha2.js';
import { equalBytes, fromB64, fromUtf8 } from '../lib/bytes';
import { keyId } from '../lib/ids';
import { goString, parseMessage } from '../lib/message';
import { msgCalls } from '../lib/tx';
import type { BoardRow } from '../lib/render';
import type { Realms } from '../chain/config';
import { ChainError, evalString, evalStrings, type ChainClient } from '../chain/types';

export type Reverified = {
  pk: Uint8Array;
  msg: Uint8Array;
  sig: Uint8Array;
  epoch: bigint;
  nonce: bigint;
  deadline: bigint;
  /** The verdict of `verify` over the rebuilt bytes (the Verify plate also runs its own trace). */
  valid: boolean;
  /** Where each input came from, for the page. */
  sources: string[];
};

export async function reverifyPost(
  client: ChainClient,
  realms: Realms,
  row: BoardRow,
  verify: (pk: Uint8Array, msg: Uint8Array, sig: Uint8Array) => boolean,
): Promise<Reverified> {
  if (!client.blockTxs)
    throw new ChainError('re-verifying a post needs a chain (the preview keeps no blocks)');
  if (row.n == null) throw new ChainError('this board page has no post numbers (pqboard before PostMessage)');

  // The signed bytes, rebuilt by the realm from what it stored.
  const msg = fromB64(evalString(await client.eval(realms.pqboard, `PostMessage(${row.n})`)));
  const m = parseMessage(msg);

  // The signature, from the post's transaction.
  const calls = (await client.blockTxs(row.height)).flatMap((tx) => {
    try {
      return msgCalls(tx);
    } catch {
      return [];
    }
  });
  const call = calls.find(
    (c) =>
      c.pkgPath === realms.pqboard && c.func === 'Post' && c.args[0] === row.id && c.args[1] === row.text,
  );
  if (!call || call.args.length < 4)
    throw new ChainError(`no pqboard.Post by this identity with this text in block ${row.height}`);
  const [, text, deadlineArg, sigArg] = call.args;
  const sig = fromB64(sigArg);

  // The key the identity held at the epoch the message names.
  // KeyAt returns (paramSet, pkB64 string, since int64).
  const keyAt = (await client.eval(realms.pqid, `KeyAt(${goString(row.id)}, ${m.epoch.toString()})`))
    .split('\n')
    .filter((l) => l.trim());
  const [param, pkB64] = evalStrings(keyAt.slice(0, 2).join('\n'));
  if (!pkB64) throw new ChainError(`pqid has no key for this identity at epoch ${m.epoch}`);
  const pk = fromB64(pkB64);

  // The rebuilt message must say what the row and the transaction say.
  const bad: string[] = [];
  if (m.chainId !== client.chainId) bad.push(`chain ${m.chainId}`);
  if (m.pqidPath !== realms.pqid) bad.push(`registry ${m.pqidPath}`);
  if (m.action !== 'authorize' || m.caller !== realms.pqboard) bad.push(`action ${m.action} for ${m.caller}`);
  if (m.id !== row.id) bad.push(`identity ${m.id}`);
  if (fromUtf8(m.payload) !== `post|${text}`) bad.push(`payload ${JSON.stringify(fromUtf8(m.payload))}`);
  if (m.deadline !== BigInt(deadlineArg))
    bad.push(`deadline ${m.deadline} (the transaction says ${deadlineArg})`);
  if (!equalBytes(m.keyHash, sha256(pk))) bad.push('key: the message names another key than pqid.KeyAt');
  if (keyId(pk) !== row.key) bad.push(`key ID ${keyId(pk)} (the board row says ${row.key})`);
  if (bad.length) throw new ChainError(`the rebuilt message does not match the post: ${bad.join('; ')}`);

  const valid = verify(pk, msg, sig);
  return {
    valid,
    pk,
    msg,
    sig,
    epoch: m.epoch,
    nonce: m.nonce,
    deadline: m.deadline,
    sources: [
      `message: pqboard.PostMessage(${row.n}), rebuilt by the realm from the nonce ${m.nonce}, epoch ${m.epoch} and deadline ${m.deadline} it stored with the post`,
      `signature and the exact text: the MsgCall in block ${row.height} (RPC block)`,
      `public key (${param}): pqid.KeyAt(id, ${m.epoch}), key ID ${keyId(pk)} as on the post`,
      'checked before verifying: chain, registry, realm, identity, text, deadline and key in the rebuilt message',
    ],
  };
}
