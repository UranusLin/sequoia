// Re-verifies a post already on the board, in the page.
//
// pqboard keeps only (id, key ID, height, text) per post: no signature,
// nonce, deadline or epoch. So the realm state alone cannot be re-verified.
// The chain still has everything: the post's transaction is in the block at
// the post's height (its MsgCall args are id, text, deadline, signature), the
// identity's public key is pqid.KeyOf, and the pqid page's activity log gives
// the board nonce used at that height. The message is then rebuilt with the
// site's encoder (lib/encode.ts, pinned to tools/fixturegen in the tests): no
// Digest helper returns it any more, because its deadline has passed.
import { sha256 } from '@noble/hashes/sha2.js';
import { fromB64, utf8 } from '../lib/bytes';
import { encodeMessage } from '../lib/encode';
import { keyId } from '../lib/ids';
import { goString } from '../lib/message';
import { msgCalls } from '../lib/tx';
import { parseActivity, parseBoard, type BoardRow } from '../lib/render';
import type { Realms } from '../chain/config';
import { ChainError, evalInt, evalStrings, type ChainClient } from '../chain/types';

export type Reverified = {
  pk: Uint8Array;
  msg: Uint8Array;
  sig: Uint8Array;
  epoch: bigint;
  nonce: bigint;
  deadline: bigint;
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
  const calls = (await client.blockTxs(row.height)).flatMap((tx) => {
    try {
      return msgCalls(tx);
    } catch {
      return [];
    }
  });
  const call = calls.find((c) => c.pkgPath === realms.pqboard && c.func === 'Post' && c.args[0] === row.id);
  if (!call || call.args.length < 4)
    throw new ChainError(`no pqboard.Post by this identity in block ${row.height}`);
  const [, text, deadlineArg, sigArg] = call.args;
  const sig = fromB64(sigArg);
  const deadline = BigInt(deadlineArg);

  const [param, pkB64] = evalStrings(await client.eval(realms.pqid, `KeyOf(${goString(row.id)})`));
  if (!pkB64) throw new ChainError('pqid has no key for this identity');
  const pk = fromB64(pkB64);
  if (keyId(pk) !== row.key)
    throw new ChainError(
      `the identity has rotated since (key ${row.key} signed the post, its key is now ${keyId(pk)}); pqid exposes only the current public key, so this post cannot be re-verified in the page`,
    );

  // The board nonce at that height: from pqid's activity log, else by counting this identity's earlier posts.
  const act = parseActivity(await client.render(realms.pqid, row.id)).find(
    (a) => a.height === row.height && a.action === 'authorize' && a.realm === realms.pqboard,
  );
  let nonce: bigint;
  let nonceSource: string;
  if (act) {
    nonce = BigInt(act.nonce);
    nonceSource = `nonce ${act.nonce}: pqid activity log at height ${row.height}`;
  } else {
    const rows = parseBoard(await client.render(realms.pqboard, ''));
    nonce = BigInt(rows.filter((r) => r.id === row.id && r.height < row.height).length);
    nonceSource = `nonce ${nonce}: counted from this identity's earlier posts on the board's first page`;
  }

  // The epoch at signing: the current one unless the identity rotated (and came back) since; try down to 0.
  const current = BigInt(evalInt(await client.eval(realms.pqid, `EpochOf(${goString(row.id)})`)));
  const payload = utf8(`post|${text}`);
  const build = (epoch: bigint) =>
    encodeMessage(
      client.chainId,
      realms.pqid,
      'authorize',
      realms.pqboard,
      row.id,
      epoch,
      sha256(pk),
      nonce,
      deadline,
      payload,
    );
  let epoch = current;
  for (let e = current; e >= 0n && current - e < 16n; e--) {
    if (verify(pk, build(e), sig)) {
      epoch = e;
      break;
    }
  }
  return {
    pk,
    msg: build(epoch),
    sig,
    epoch,
    nonce,
    deadline,
    sources: [
      `signature, deadline ${deadline} and the exact text: the MsgCall in block ${row.height} (RPC block)`,
      `public key (${param}): pqid.KeyOf, key ID ${keyId(pk)} as on the post`,
      nonceSource,
      `epoch ${epoch}: pqid.EpochOf is ${current}`,
      `message: rebuilt in the page (chain ${client.chainId}, caller ${realms.pqboard})`,
    ],
  };
}
