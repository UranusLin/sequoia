// Plates IV-VII: vault, notary, council, admin. Each: what it shows, a flow
// where the browser can run it, and the lines of Gno a realm needs. With a
// chain configured, vault and notary run live; council and admin show the
// chain's state read-only, plus a walkthrough on the in-page simulator that is
// labelled as such.
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { client, isPreview, walkthrough } from '../chain';
import { config } from '../chain/config';
import type { MockChain } from '../chain/mock';
import { evalInt, evalString, evalStrings, type ChainClient } from '../chain/types';
import {
  approveSpec,
  attestSpec,
  proposeSpec,
  deadlineFromNow,
  registerSpec,
  setMessageSpec,
  signedCall,
  withdrawSpec,
  type Signer,
} from '../flows/signedCall';
import { useIdentity } from '../state/identity';
import { makeSigner, type Ident } from '../flows/signers';
import { useSignedCall } from '../state/useCall';
import { FlowLog } from '../components/FlowLog';
import { Code, Id, Note, Plate } from '../components/ui';
import { goString } from '../lib/message';
import { fromB64, toHex, utf8 } from '../lib/bytes';
import { workerPow } from '../crypto/signer';
import { checkDifficulty, powText, type PowChallenge, type PowProgress } from '../lib/pow';
import { workerKeygen } from '../crypto/signer';
import { standaloneId, PARAM_128S } from '../lib/ids';
import { keyValues, parseCouncil, parseNotary, type Attestation, type CouncilView } from '../lib/render';

const fmt = (n: number) => n.toLocaleString('en-US');

function NeedsKey({ children, what }: { children: ReactNode; what?: string }) {
  const { registered } = useIdentity();
  if (registered) return <>{children}</>;
  return (
    <p className="needs-key">
      {what ?? 'Needs a registered identity'}: generate and register one in <a href="#board">Plate III</a>,
      then come back.
    </p>
  );
}

function LiveTag({ children }: { children?: ReactNode }) {
  return <span className="tag tag-live">{children ?? 'live'}</span>;
}

function PreviewTag({ children }: { children?: ReactNode }) {
  return <span className="tag">{children ?? 'simulated in this page'}</span>;
}

/** Registers the visitor's key in the walkthrough simulator (a real signature, checked by the simulator). */
async function ensureInWalkthrough(ident: Ident, signer: Signer) {
  const st = evalString(await walkthrough.eval(config.realms.pqid, `Status(${goString(ident.id)})`));
  if (st === 'active') return;
  await signedCall(
    walkthrough,
    config.realms,
    registerSpec(config.realms, ident.pk, await deadlineFromNow(walkthrough)),
    signer,
  );
}

// ---------------------------------------------------------------- Vault

type FundResult = {
  amountUgnot: number;
  height: number | null;
  gasUsed: number | null;
  txHash: string | null;
};

/**
 * The demo funder (relayer/cmd/funder): a proof-of-work challenge bound to the
 * identity, solved in the worker with progress, then one deposit, once per
 * identity ever.
 */
async function demoFund(
  id: string,
  onPow: (p: PowProgress) => void,
  signal?: AbortSignal,
): Promise<FundResult> {
  const base = config.demoFunderUrl.replace(/\/+$/, '');
  const post = async (path: string, body: unknown) => {
    let r: Response;
    try {
      r = await fetch(base + path, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });
    } catch {
      throw new Error(`The demo funder at ${config.demoFunderUrl} did not answer.`);
    }
    const j = (await r.json().catch(() => ({}))) as Record<string, unknown> & { error?: string };
    if (!r.ok) throw new Error(j.error ?? `demo funder: HTTP ${r.status}`);
    return j;
  };
  const ch = (await post('/v1/challenge', { action: 'fund', subject: id })) as unknown as PowChallenge;
  const bits = checkDifficulty(ch.difficulty);
  onPow({ tried: 0, ms: 0, bits });
  const sol = await workerPow(fromB64(ch.challenge), bits, (p) => onPow({ ...p, bits }), {
    signal,
    expiresAt: ch.expiresAt,
  });
  onPow({ tried: sol.tried, ms: sol.ms, bits, done: true });
  return (await post('/v1/fund', {
    id,
    pow: { challenge: ch.challenge, nonce: sol.nonce },
  })) as unknown as FundResult;
}

async function balanceOf(c: ChainClient, id: string) {
  return evalInt(await c.eval(config.realms.pqvault, `BalanceOf(${goString(id)})`));
}

export function Vault() {
  const { ident, signer } = useIdentity();
  const call = useSignedCall();
  const [to, setTo] = useState('g1v4exjmjlta047h6lta047h6lta047h6lv8sj8d');
  const [amount, setAmount] = useState('250000');
  const [balance, setBalance] = useState<number | null>(null);
  const [demoBalance, setDemoBalance] = useState<number | null>(null);
  const [fund, setFund] = useState<{ busy?: boolean; ok?: FundResult; error?: string; pow?: PowProgress }>(
    {},
  );
  const [err, setErr] = useState('');

  const refresh = useCallback(async () => {
    try {
      if (config.demoIdentity && !isPreview) setDemoBalance(await balanceOf(client, config.demoIdentity));
      if (ident) setBalance(await balanceOf(client, ident.id));
      setErr('');
    } catch (e) {
      setErr((e as Error).message);
    }
  }, [ident]);
  useEffect(() => {
    void Promise.resolve().then(refresh);
  }, [refresh]);

  async function previewCredit() {
    if (!ident) return;
    (client as MockChain).previewDeposit(ident.id, 5_000_000);
    refresh();
  }
  const fundAbort = useRef<AbortController | null>(null);
  async function liveFund() {
    if (!ident) return;
    setFund({ busy: true });
    let last: PowProgress | undefined;
    const ctrl = new AbortController();
    fundAbort.current = ctrl;
    try {
      const ok = await demoFund(
        ident.id,
        (pow) => {
          last = pow;
          setFund({ busy: true, pow });
        },
        ctrl.signal,
      );
      setFund({ ok, pow: last });
    } catch (e) {
      setFund({ error: (e as Error).message, pow: last });
    }
    refresh();
  }
  async function withdraw() {
    if (!ident || !signer) return;
    await call.run(
      async () => withdrawSpec(config.realms, ident.id, to, Number(amount), await deadlineFromNow(client)),
      signer,
    );
    refresh();
  }

  const funder = !isPreview && !!config.demoFunderUrl;
  return (
    <Plate
      id="vault"
      numeral="IV"
      name="Vault"
      title="Assets only the post-quantum key can move"
      margin={
        <>
          <Note label="Measured">
            <code>Withdraw</code> 55.9–58.1 M gas on gnodev; a withdrawal with a zero signature failed in its
            block at 49.9 M, balance unchanged (docs/e2e-gnodev.md, steps 5–12).
          </Note>
          <Note label="Deposits">
            <code>Deposit</code> must be a direct call that sends ugnot, so the relayer cannot make it.{' '}
            {isPreview
              ? 'The preview credits 5 GNOT directly.'
              : funder
                ? 'A separate demo funder (relayer/cmd/funder) makes one fixed deposit per identity, ever, from its own throwaway key, after a few seconds of proof of work bound to your identity. It can only call Deposit, for an active pq1 identity, within a total and a daily cap.'
                : 'Use gnokey (command below) from any funded account.'}
          </Note>
          <Note label="Limit">
            If the key is lost or revoked, the balance stays in the vault for good. There is no recovery path
            by design.
          </Note>
        </>
      }
    >
      <p>
        <code>r/pqvault</code> keeps ugnot per identity. Anyone may fund an identity; only a signature by its
        current key, naming recipient, amount and deadline, can withdraw. An account key alone, even the one
        that bound the identity, cannot.
      </p>
      {!isPreview && config.demoIdentity && (
        <div className="readout">
          <p className="label">
            Demo identity <LiveTag />
          </p>
          <p className="small">
            <Id id={config.demoIdentity} full /> holds{' '}
            <strong className="mono">{demoBalance == null ? '–' : `${fmt(demoBalance)} ugnot`}</strong>,
            funded by the dev stack. You cannot withdraw it: you do not hold its key, and no account can sign
            for it. That is the point.
          </p>
        </div>
      )}
      <NeedsKey>
        <div className="form-grid">
          <p className="small">
            Your identity {ident && <Id id={ident.id} full />} has a balance of{' '}
            <strong className="mono">{balance == null ? '–' : `${fmt(balance)} ugnot`}</strong>{' '}
            {!isPreview && <LiveTag>read from the realm</LiveTag>}{' '}
            <button type="button" className="link" onClick={refresh}>
              check
            </button>
          </p>
          {isPreview ? (
            <div className="actions">
              <button type="button" className="btn" onClick={previewCredit}>
                Credit 5,000,000 ugnot (preview only)
              </button>
            </div>
          ) : funder ? (
            <div className="actions">
              <button type="button" className="btn" onClick={liveFund} disabled={fund.busy || !!fund.ok}>
                {fund.busy ? 'Funding…' : 'Fund my identity (testnet demo, 1,000,000 ugnot)'}
              </button>
              {fund.pow && (
                <span className="small mono" data-testid="fund-pow">
                  proof of work: {powText(fund.pow)}
                </span>
              )}
              {fund.busy && fund.pow && !fund.pow.done && (
                <button
                  type="button"
                  className="link"
                  onClick={() => fundAbort.current?.abort()}
                  data-testid="fund-pow-cancel"
                >
                  Cancel
                </button>
              )}
              {fund.ok && (
                <span className="small mono" data-testid="fund-ok">
                  deposited {fmt(fund.ok.amountUgnot)} ugnot at height {fund.ok.height ?? '?'}, gas{' '}
                  {fund.ok.gasUsed != null ? fmt(fund.ok.gasUsed) : '?'}
                </span>
              )}
              {fund.error && <span className="flow-error small">{fund.error}</span>}
            </div>
          ) : (
            <Code
              wrap
            >{`gnokey maketx call -pkgpath ${config.realms.pqvault} -func Deposit -args ${ident?.id ?? '<id>'} -send 1000000ugnot -gas-fee 1000000ugnot -gas-wanted 30000000 -broadcast -chainid ${config.chainId} -remote <node> <your key>`}</Code>
          )}
          <label className="field">
            <span>Recipient address</span>
            <input value={to} onChange={(e) => setTo(e.target.value.trim())} spellCheck={false} />
          </label>
          <label className="field field-narrow">
            <span>Amount (ugnot)</span>
            <input
              value={amount}
              inputMode="numeric"
              onChange={(e) => setAmount(e.target.value.replace(/\D/g, ''))}
            />
          </label>
          <div className="actions">
            <button type="button" className="btn btn-primary" onClick={withdraw} disabled={!amount}>
              Sign and withdraw
            </button>
          </div>
        </div>
        {err && <p className="flow-error">{err}</p>}
        <FlowLog state={call.state} title="Withdraw · pqvault.Withdraw" />
      </NeedsKey>
      <Code label="r/pqvault">{`func Withdraw(cur realm, id string, to address, amount int64, deadline int64, sig []byte) {
	payload := withdrawPayload(to, amount)               // "withdraw|<to>|<n>ugnot"
	pqid.Authorize(cross(cur), id, deadline, payload, sig)
	// ... debit id, then send the coins
}`}</Code>
    </Plate>
  );
}

// ---------------------------------------------------------------- Notary

async function sha256Hex(bytes: Uint8Array) {
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes as BufferSource)));
}

export function Notary() {
  const { ident, signer } = useIdentity();
  const call = useSignedCall();
  const [doc, setDoc] = useState('Sequoia release notes, v0.1');
  const [hash, setHash] = useState('');
  const [source, setSource] = useState('');
  const [note, setNote] = useState('reviewed and approved');
  const [drag, setDrag] = useState(false);
  const [lookup, setLookup] = useState<{ hash: string; rows?: Attestation[]; error?: string } | null>(null);

  async function hashBytes(bytes: Uint8Array, from: string) {
    setHash(await sha256Hex(bytes));
    setSource(from);
    setLookup(null);
  }
  async function onFile(f: File | undefined) {
    if (f) await hashBytes(new Uint8Array(await f.arrayBuffer()), `file “${f.name}”, ${fmt(f.size)} bytes`);
  }
  async function attest() {
    if (!ident || !signer || !hash) return;
    const r = await call.run(
      async () => attestSpec(config.realms, ident.id, hash, note, await deadlineFromNow(client)),
      signer,
    );
    if (r) look(hash);
  }
  async function look(h = hash) {
    if (!/^[0-9a-f]{64}$/.test(h)) {
      setLookup({ hash: h, error: 'A document hash is 64 lower-case hex digits.' });
      return;
    }
    try {
      setLookup({ hash: h, rows: parseNotary(await client.render(config.realms.pqnotary, `hash/${h}`)) });
    } catch (e) {
      setLookup({ hash: h, error: (e as Error).message });
    }
  }

  return (
    <Plate
      id="notary"
      numeral="V"
      name="Notary"
      title="Signed records of what a document was"
      margin={
        <>
          <Note label="Measured">
            <code>Attest</code> 55.4 M gas on gnodev; an attestation past its deadline failed in its block at
            5.9 M, before any signature work (docs/e2e-gnodev.md, steps 10 and 15).
          </Note>
          <Note label="Privacy">
            The file is read and hashed in this page with WebCrypto. It is never uploaded; only its SHA-256
            hash is signed and sent.
          </Note>
        </>
      }
    >
      <p>
        <code>r/pqnotary</code> stores an identity's attestation of a document hash with a short note, listed
        by document and by identity. Two identities can attest the same document.
      </p>
      <div className="form-grid">
        <label
          className={`dropzone ${drag ? 'is-over' : ''}`}
          onDragOver={(e) => {
            e.preventDefault();
            setDrag(true);
          }}
          onDragLeave={() => setDrag(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDrag(false);
            void onFile(e.dataTransfer.files?.[0]);
          }}
        >
          <span className="dropzone-title">Drop a file here, or choose one</span>
          <span className="small muted">Hashed in this page. The file never leaves it.</span>
          <input type="file" className="sr-only" onChange={(e) => void onFile(e.target.files?.[0])} />
        </label>
        <details className="text-doc">
          <summary>…or hash a piece of text</summary>
          <label className="field">
            <span>Document text</span>
            <textarea rows={2} value={doc} onChange={(e) => setDoc(e.target.value)} />
          </label>
          <div className="actions">
            <button type="button" className="btn" onClick={() => hashBytes(utf8(doc), 'the text above')}>
              Hash the text
            </button>
          </div>
        </details>
        <p className="mono small wrap hash-out">
          SHA-256 {hash || '–'}
          {source && <span className="muted hash-src">{source}</span>}
        </p>
        <NeedsKey what="Attesting needs a registered identity">
          <label className="field">
            <span>Note (at most 140 bytes)</span>
            <input value={note} maxLength={140} onChange={(e) => setNote(e.target.value)} />
          </label>
          <div className="actions">
            <button type="button" className="btn btn-primary" onClick={attest} disabled={!hash}>
              Sign and attest
            </button>
          </div>
        </NeedsKey>
        <div className="actions">
          <button type="button" className="btn" onClick={() => look()} disabled={!hash}>
            Look up this hash
          </button>
          <span className="small muted">Reading needs no key.</span>
        </div>
      </div>
      <FlowLog state={call.state} title="Attest · pqnotary.Attest" />
      {lookup && (
        <div className="lookup" aria-live="polite">
          <p className="label">
            Document {lookup.hash.slice(0, 16)}… {!isPreview && <LiveTag>read from the realm</LiveTag>}
            {isPreview && <PreviewTag />}
          </p>
          {lookup.error ? (
            <p className="flow-error">{lookup.error}</p>
          ) : lookup.rows && lookup.rows.length ? (
            <div className="table-wrap">
              <table className="data">
                <thead>
                  <tr>
                    <th>height</th>
                    <th>identity</th>
                    <th>key ID</th>
                    <th>note</th>
                  </tr>
                </thead>
                <tbody>
                  {lookup.rows.map((a, i) => (
                    <tr key={i}>
                      <td className="mono">{a.height}</td>
                      <td>
                        <Id id={a.id} />
                      </td>
                      <td className="mono">{a.key}</td>
                      <td>{a.note}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="small">No attestations of this document yet.</p>
          )}
        </div>
      )}
      <Code label="r/pqnotary">{`payload := attestPayload(docHash, note)                // "attest|<64 hex>|<note>"
_, key := pqid.Authorize(cross(cur), id, deadline, payload, sig)`}</Code>
    </Plate>
  );
}

// ---------------------------------------------------------------- Council

function LiveCouncil() {
  const [view, setView] = useState<CouncilView | null>(null);
  const [err, setErr] = useState('');
  const load = useCallback(async () => {
    if (config.demoCouncil == null) return;
    try {
      setView(parseCouncil(await client.render(config.realms.pqcouncil, `council/${config.demoCouncil}`)));
      setErr('');
    } catch (e) {
      setErr((e as Error).message);
    }
  }, []);
  useEffect(() => {
    void Promise.resolve().then(load);
  }, [load]);
  if (config.demoCouncil == null)
    return <p className="muted small">No demo council is configured (VITE_DEMO_COUNCIL).</p>;
  return (
    <div className="readout">
      <p className="label">
        {view?.title ?? `Council ${config.demoCouncil}`} <LiveTag>read-only, from the realm</LiveTag>{' '}
        <button type="button" className="link" onClick={load}>
          reload
        </button>
      </p>
      {err && <p className="flow-error">{err}</p>}
      {view && (
        <>
          <p className="small">
            Threshold {view.threshold} · {view.status}
          </p>
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>member</th>
                  <th>pqid status</th>
                  <th>confirmed</th>
                </tr>
              </thead>
              <tbody>
                {view.members.map((m) => (
                  <tr key={m.id}>
                    <td>
                      <Id id={m.id} full />
                    </td>
                    <td>{m.status}</td>
                    <td>{m.confirmed}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>#</th>
                  <th>approvals</th>
                  <th>text</th>
                </tr>
              </thead>
              <tbody>
                {view.proposals.map((p) => (
                  <tr key={p.n}>
                    <td className="mono">{p.n}</td>
                    <td className="nowrap">{p.approvals}</td>
                    <td>{p.text}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="small muted">
            Approving needs a member's key, and you hold neither. Creating a council (<code>NewCouncil</code>)
            is an ordinary account call that the relayer does not make. So this view is read-only; the
            walkthrough below runs the same calls in the page.
          </p>
        </>
      )}
    </div>
  );
}

type CouncilState = { second: Ident; council: number; proposal: number | null; text: string };

export function Council() {
  const { ident, signer } = useIdentity();
  const call = useSignedCall(walkthrough);
  const [setup, setSetup] = useState<CouncilState | null>(null);
  const [busy, setBusy] = useState('');
  const [err, setErr] = useState('');
  const [tally, setTally] = useState<{ approvals: string[]; passedAt: number } | null>(null);
  const w = walkthrough;

  async function prepare() {
    if (!ident || !signer) return;
    setErr('');
    try {
      if (!isPreview) {
        setBusy('Registering your key in the in-page simulator…');
        await ensureInWalkthrough(ident, signer);
      }
      setBusy('Generating and registering a second key…');
      const k = await workerKeygen();
      const second: Ident = { pk: k.pk, sk: k.sk, id: standaloneId(PARAM_128S, k.pk) };
      await signedCall(
        w,
        config.realms,
        registerSpec(config.realms, second.pk, await deadlineFromNow(w)),
        makeSigner(second),
      );
      setBusy('Creating a 2-of-2 council…');
      const text = 'Adopt post-quantum approval for the treasury';
      const c = await w.relay(config.realms.pqcouncil, 'NewCouncil', [`${ident.id},${second.id}`, '2']);
      setSetup({ second, council: c.returned ?? 0, proposal: null, text });
      setTally({ approvals: [], passedAt: 0 });
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy('');
    }
  }

  async function propose() {
    if (!setup || !ident || !signer) return;
    const r = await call.run(
      proposeSpec(config.realms, setup.council, ident.id, setup.text, await deadlineFromNow(w)),
      signer,
    );
    if (r?.relay.returned == null) return;
    const pr = w.proposal(setup.council, r.relay.returned);
    setSetup({ ...setup, proposal: r.relay.returned });
    setTally({ approvals: pr.approvals, passedAt: pr.passedAt });
  }

  async function approveSecond() {
    if (!setup || setup.proposal == null) return;
    await call.run(
      approveSpec(
        config.realms,
        setup.council,
        setup.proposal,
        setup.text,
        setup.second.id,
        await deadlineFromNow(w),
      ),
      makeSigner(setup.second),
    );
    const pr = w.proposal(setup.council, setup.proposal);
    setTally({ approvals: pr.approvals, passedAt: pr.passedAt });
  }

  const approved = (id: string) => tally?.approvals.includes(id);

  return (
    <Plate
      id="council"
      numeral="VI"
      name="Council"
      title="M of N identities approve one text"
      margin={
        <>
          <Note label="Measured">
            <code>Propose</code> 56.0 M and <code>Approve</code> 57.4 M gas on gnodev; a third approval after
            the proposal passed was refused (docs/e2e-gnodev.md, step 13).
          </Note>
          <Note label="Relayer">
            <code>Propose</code> and <code>Approve</code> are signed and relayed. <code>NewCouncil</code> is
            an ordinary account call, not on the relayer's allowlist.
          </Note>
        </>
      }
    >
      <p>
        <code>r/pqcouncil</code> passes a short text resolution once a threshold of member identities approve
        it. A member proposes with a signature, which counts as its approval. Each approval signs council,
        proposal and text, so it cannot be moved to another proposal with the same words.
      </p>
      {!isPreview && <LiveCouncil />}
      <div className={isPreview ? '' : 'walkthrough'}>
        {!isPreview && (
          <p className="label">
            Walkthrough <PreviewTag>simulated in this page, not on the chain</PreviewTag>
          </p>
        )}
        <NeedsKey what="The walkthrough uses your key">
          {!setup ? (
            <div className="actions">
              <button type="button" className="btn btn-primary" onClick={prepare} disabled={!!busy}>
                Set up a 2-of-2 council (you and a second browser key){isPreview ? '' : ', in the simulator'}
              </button>
              {busy && <span className="small">{busy}</span>}
            </div>
          ) : (
            <div className="council">
              <p className="mono small">
                council {setup.council} ·{' '}
                {setup.proposal == null ? 'no proposal yet' : `proposal ${setup.proposal}`} · “{setup.text}”
              </p>
              <ul className="tally">
                <li className={approved(ident!.id) ? 'ok' : ''}>
                  you, <Id id={ident!.id} full /> {approved(ident!.id) ? '· approved' : ''}
                </li>
                <li className={approved(setup.second.id) ? 'ok' : ''}>
                  second key, <Id id={setup.second.id} full /> {approved(setup.second.id) ? '· approved' : ''}
                </li>
              </ul>
              <p className="tally-state">
                {tally?.passedAt ? (
                  <strong className="ok">Passed at height {tally.passedAt}.</strong>
                ) : (
                  `${tally?.approvals.length ?? 0} of 2, open`
                )}
              </p>
              <div className="actions">
                <button type="button" className="btn" onClick={propose} disabled={setup.proposal != null}>
                  Propose as you (counts as your approval)
                </button>
                <button
                  type="button"
                  className="btn"
                  onClick={approveSecond}
                  disabled={setup.proposal == null || approved(setup.second.id)}
                >
                  Approve as the second key
                </button>
              </div>
            </div>
          )}
          {err && <p className="flow-error">{err}</p>}
          <FlowLog state={call.state} title="Propose and approve · pqcouncil (simulated)" />
        </NeedsKey>
      </div>
      <Code label="r/pqcouncil">{`payload := "approve|" + strconv.Itoa(c) + "|" + strconv.Itoa(p) + "|" + pr.text
_, key := pqid.Authorize(cross(cur), id, deadline, payload, sig)
pr.approvals.Set(id, key)
if pr.approvals.Size() >= cl.threshold { pr.passedAt = runtime.ChainHeight() }`}</Code>
    </Plate>
  );
}

// ---------------------------------------------------------------- Admin

type ConfigView = { admin: string; pending: string; message: string; deployer: string; initialised: boolean };

function LiveAdmin() {
  const [v, setV] = useState<ConfigView | null>(null);
  const [err, setErr] = useState('');
  const load = useCallback(async () => {
    try {
      const r = config.realms.pqconfig;
      const [admin, pending] = evalStrings(await client.eval(r, 'Admin()'));
      const message = evalString(await client.eval(r, 'Message()'));
      const deployer = /^\("?([^" ]+)"? /.exec(await client.eval(r, 'Deployer()'))?.[1] ?? '';
      const page = await client.render(r, '');
      const kv = keyValues(page);
      // The page and the getters must agree; the getters are the source.
      setV({ admin, pending, message, deployer, initialised: !!admin && (kv.admin ?? admin) === admin });
      setErr('');
    } catch (e) {
      setErr((e as Error).message);
    }
  }, []);
  useEffect(() => {
    void Promise.resolve().then(load);
  }, [load]);
  return (
    <div className="readout">
      <p className="label">
        {config.realms.pqconfig} <LiveTag>read-only, from the realm</LiveTag>{' '}
        <button type="button" className="link" onClick={load}>
          reload
        </button>
      </p>
      {err && <p className="flow-error">{err}</p>}
      {v && (
        <dl className="specimen">
          <div>
            <dt>admin</dt>
            <dd>{v.admin ? <Id id={v.admin} full /> : 'none: Init not called yet'}</dd>
          </div>
          <div>
            <dt>pending admin</dt>
            <dd>{v.pending ? <Id id={v.pending} full /> : 'none'}</dd>
          </div>
          <div>
            <dt>message</dt>
            <dd>“{v.message}”</dd>
          </div>
          <div>
            <dt>deployer</dt>
            <dd>
              <Id id={v.deployer} full />{' '}
              <span className="small muted">(may call Init once; no power after)</span>
            </dd>
          </div>
        </dl>
      )}
      <p className="small muted">
        Only the admin identity's key can sign a change, and you do not hold it. <code>r/pqconfig</code> is
        not on the relayer's allowlist either. The walkthrough below runs the admin calls in the page.
      </p>
    </div>
  );
}

export function Admin() {
  const { ident, signer } = useIdentity();
  const call = useSignedCall(walkthrough);
  const [msg, setMsg] = useState('hello pq');
  const [state, setState] = useState<{ admin: string; message: string } | null>(null);
  const [err, setErr] = useState('');

  async function set() {
    if (!ident || !signer) return;
    setErr('');
    try {
      if (!isPreview) await ensureInWalkthrough(ident, signer);
    } catch (e) {
      setErr((e as Error).message);
      return;
    }
    walkthrough.previewSetAdmin(ident.id);
    await call.run(setMessageSpec(config.realms, ident.id, msg, await deadlineFromNow(walkthrough)), signer);
    setState(walkthrough.configState());
  }

  return (
    <Plate
      id="admin"
      numeral="VII"
      name="Admin"
      title="A realm whose admin is a post-quantum identity"
      margin={
        <>
          <Note label="Measured">
            <code>SetMessage</code> 54.8 M, <code>OfferAdmin</code> 56.7 M, <code>AcceptAdmin</code> 57.2 M
            gas on gnodev. After the handover, the old admin's valid signature failed in its block; an offer
            whose admin rotated since was refused before any signature work (docs/e2e-gnodev.md, steps 14 and
            14b).
          </Note>
          <Note label="Deploy">
            <code>r/pqconfig</code>'s first admin is set once by <code>Init</code>, which only the deploying
            account may call. Every admin payload names the role, <code>config</code>. The walkthrough makes
            you the admin in the simulator; on a chain only <code>Init</code> or a signed handover can.
          </Note>
        </>
      }
    >
      <p>
        <code>p/pqadmin</code> is a package any realm can embed: the admin is an identity, each admin action
        is signed, and a handover needs an offer by the current admin and an acceptance signed by the new one.
      </p>
      {!isPreview && <LiveAdmin />}
      <div className={isPreview ? '' : 'walkthrough'}>
        {!isPreview && (
          <p className="label">
            Walkthrough <PreviewTag>simulated in this page, not on the chain</PreviewTag>
          </p>
        )}
        <NeedsKey what="The walkthrough uses your key">
          <div className="form-grid">
            <label className="field">
              <span>Configuration message (one line, at most 140 bytes)</span>
              <input value={msg} maxLength={140} onChange={(e) => setMsg(e.target.value)} />
            </label>
            <div className="actions">
              <button type="button" className="btn btn-primary" onClick={set}>
                Sign and set{isPreview ? '' : ' (simulated)'}
              </button>
            </div>
            {state && (
              <p className="small">
                admin <Id id={state.admin} full /> · message “{state.message}”
              </p>
            )}
          </div>
          {err && <p className="flow-error">{err}</p>}
          <FlowLog state={call.state} title="SetMessage · pqconfig.SetMessage via p/pqadmin (simulated)" />
        </NeedsKey>
      </div>
      <Code label="r/pqconfig · the closure is built per call, never stored">{`func auth(cur realm) pqadmin.AuthorizeFunc {
	return func(id string, deadline int64, payload string, sig []byte) (uint64, string) {
		return pqid.Authorize(cross(cur), id, deadline, payload, sig)
	}
}

func SetMessage(cur realm, msg string, deadline int64, sig []byte) {
	action := setAction(msg)                              // payload "admin|config|set-message|<msg>"
	key := mustAdmin().Authorize(auth(cur), action, deadline, sig)
	message = msg
}`}</Code>
    </Plate>
  );
}
