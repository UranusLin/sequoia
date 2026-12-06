// Plates IV-VII: vault, notary, council, admin. Each: what it shows, a flow
// where the browser can run it, and the lines of Gno a realm needs.
import { useState, type ReactNode } from 'react';
import { client, isPreview } from '../chain';
import { config } from '../chain/config';
import type { MockChain } from '../chain/mock';
import { evalInt } from '../chain/types';
import {
  approveSpec,
  attestSpec,
  proposeSpec,
  deadlineFromNow,
  registerSpec,
  setMessageSpec,
  signedCall,
  withdrawSpec,
} from '../flows/signedCall';
import { useIdentity } from '../state/identity';
import { makeSigner, type Ident } from '../flows/signers';
import { useSignedCall } from '../state/useCall';
import { FlowLog } from '../components/FlowLog';
import { Code, Note, Plate } from '../components/ui';
import { goString } from '../lib/message';
import { toHex, utf8 } from '../lib/bytes';
import { workerKeygen } from '../crypto/signer';
import { standaloneId, PARAM_128S } from '../lib/ids';

const mock = () => client as MockChain;

function NeedsKey({ children }: { children: ReactNode }) {
  const { registered } = useIdentity();
  if (registered) return <>{children}</>;
  return (
    <p className="needs-key">
      Needs a registered identity: generate and register one in <a href="#board">Plate III</a>, then come
      back.
    </p>
  );
}

// ---------------------------------------------------------------- Vault

export function Vault() {
  const { ident, signer } = useIdentity();
  const call = useSignedCall();
  const [to, setTo] = useState('g1v4exjmjlta047h6lta047h6lta047h6lv8sj8d');
  const [amount, setAmount] = useState('1000000');
  const [balance, setBalance] = useState<number | null>(null);

  async function refresh() {
    if (!ident) return;
    setBalance(evalInt(await client.eval(config.realms.pqvault, `BalanceOf(${goString(ident.id)})`)));
  }
  async function deposit() {
    if (!ident) return;
    mock().previewDeposit(ident.id, 5_000_000);
    refresh();
  }
  async function withdraw() {
    if (!ident || !signer) return;
    await call.run(
      withdrawSpec(config.realms, ident.id, to, Number(amount), await deadlineFromNow(client)),
      signer,
    );
    refresh();
  }

  return (
    <Plate
      id="vault"
      numeral="IV"
      name="Vault"
      title="Assets only the post-quantum key can move"
      margin={
        <>
          <Note label="Measured">
            <code>Withdraw</code> 56.1–56.5 M gas over three runs; a withdrawal with a zero signature failed
            in its block at 49.6 M, balance unchanged (docs/e2e-gnodev.md, steps 5–12).
          </Note>
          <Note label="Deposits">
            <code>Deposit</code> must be a direct call that sends ugnot, so it cannot go through the relayer.{' '}
            {isPreview ? 'The preview credits 5 GNOT directly.' : 'Use gnokey (command below).'}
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
      <NeedsKey>
        <div className="form-grid">
          <p className="mono small">
            balance {balance == null ? '–' : `${balance.toLocaleString('en-US')} ugnot`}{' '}
            <button type="button" className="link" onClick={refresh}>
              check
            </button>
          </p>
          {isPreview ? (
            <button type="button" className="btn" onClick={deposit}>
              Credit 5,000,000 ugnot (preview only)
            </button>
          ) : (
            <Code>{`gnokey maketx call -pkgpath ${config.realms.pqvault} -func Deposit -args ${ident?.id ?? '<id>'} -send 5000000ugnot ...`}</Code>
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

export function Notary() {
  const { ident, signer } = useIdentity();
  const call = useSignedCall();
  const [doc, setDoc] = useState('Sequoia release notes, v0.1');
  const [hash, setHash] = useState('');
  const [note, setNote] = useState('reviewed and approved');

  async function hashText(bytes: Uint8Array) {
    const d = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes as BufferSource));
    setHash(toHex(d));
  }
  async function attest() {
    if (!ident || !signer || !hash) return;
    await call.run(attestSpec(config.realms, ident.id, hash, note, await deadlineFromNow(client)), signer);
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
            <code>Attest</code> 56.8 M gas; an attestation past its deadline failed in its block at 5.5 M,
            before any signature work (docs/e2e-gnodev.md, steps 10 and 15).
          </Note>
          <Note label="Privacy">
            Only the SHA-256 hash leaves this page. The document itself is hashed here with WebCrypto.
          </Note>
        </>
      }
    >
      <p>
        <code>r/pqnotary</code> stores an identity's attestation of a document hash with a short note, listed
        by document and by identity. Two identities can attest the same document.
      </p>
      <NeedsKey>
        <div className="form-grid">
          <label className="field">
            <span>Document text (or choose a file)</span>
            <textarea rows={2} value={doc} onChange={(e) => setDoc(e.target.value)} />
          </label>
          <div className="actions">
            <button type="button" className="btn" onClick={() => hashText(utf8(doc))}>
              Hash the text
            </button>
            <label className="btn btn-file">
              Hash a file
              <input
                type="file"
                className="sr-only"
                onChange={async (e) => {
                  const f = e.target.files?.[0];
                  if (f) hashText(new Uint8Array(await f.arrayBuffer()));
                }}
              />
            </label>
          </div>
          <p className="mono small wrap">SHA-256 {hash || '–'}</p>
          <label className="field">
            <span>Note (at most 140 bytes)</span>
            <input value={note} maxLength={140} onChange={(e) => setNote(e.target.value)} />
          </label>
          <div className="actions">
            <button type="button" className="btn btn-primary" onClick={attest} disabled={!hash}>
              Sign and attest
            </button>
          </div>
        </div>
        <FlowLog state={call.state} title="Attest · pqnotary.Attest" />
      </NeedsKey>
      <Code label="r/pqnotary">{`payload := attestPayload(docHash, note)                // "attest|<64 hex>|<note>"
_, key := pqid.Authorize(cross(cur), id, deadline, payload, sig)`}</Code>
    </Plate>
  );
}

// ---------------------------------------------------------------- Council

type CouncilState = { second: Ident; council: number; proposal: number | null; text: string };

export function Council() {
  const { ident, signer } = useIdentity();
  const call = useSignedCall();
  const [setup, setSetup] = useState<CouncilState | null>(null);
  const [busy, setBusy] = useState('');
  const [err, setErr] = useState('');
  const [tally, setTally] = useState<{ approvals: string[]; passedAt: number } | null>(null);

  async function prepare() {
    if (!ident) return;
    setErr('');
    try {
      setBusy('Generating and registering a second key…');
      const k = await workerKeygen();
      const second: Ident = { pk: k.pk, sk: k.sk, id: standaloneId(PARAM_128S, k.pk) };
      const s2 = makeSigner(second);
      await signedCall(
        client,
        config.realms,
        registerSpec(config.realms, second.pk, await deadlineFromNow(client)),
        s2,
      );
      setBusy('Creating a 2-of-2 council…');
      const text = 'Adopt post-quantum approval for the treasury';
      const c = await client.relay(config.realms.pqcouncil, 'NewCouncil', [`${ident.id},${second.id}`, '2']);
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
      proposeSpec(config.realms, setup.council, ident.id, setup.text, await deadlineFromNow(client)),
      signer,
    );
    if (r?.relay.returned == null) return;
    const pr = mock().proposal(setup.council, r.relay.returned);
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
        await deadlineFromNow(client),
      ),
      makeSigner(setup.second),
    );
    const pr = mock().proposal(setup.council, setup.proposal);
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
            <code>Approve</code> 55.0 M and 58.5 M gas; the council reached 2 of 3 on gnodev, and a third
            approval after it passed was refused (docs/e2e-gnodev.md, step 13).
          </Note>
          <Note label="Relayer">
            <code>Propose</code> and <code>Approve</code> are signed and relayed. <code>NewCouncil</code> is
            an ordinary account call, not on the relayer's allowlist.{' '}
            {isPreview ? 'The preview runs it directly.' : 'Create the council with gnokey.'}
          </Note>
        </>
      }
    >
      <p>
        <code>r/pqcouncil</code> passes a short text resolution once a threshold of member identities approve
        it. A member proposes with a signature, which counts as its approval. Each approval signs council,
        proposal and text, so it cannot be moved to another proposal with the same words.
      </p>
      <NeedsKey>
        {!isPreview ? (
          <p className="muted">
            On a chain, create the council with gnokey. The live propose and approve forms are not built in
            this round.
          </p>
        ) : !setup ? (
          <div className="actions">
            <button type="button" className="btn btn-primary" onClick={prepare} disabled={!!busy}>
              Set up a 2-of-2 council (you and a second browser key)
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
                you, {ident!.id.slice(0, 12)}… {approved(ident!.id) ? '· approved' : ''}
              </li>
              <li className={approved(setup.second.id) ? 'ok' : ''}>
                second key, {setup.second.id.slice(0, 12)}… {approved(setup.second.id) ? '· approved' : ''}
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
        <FlowLog state={call.state} title="Propose and approve · pqcouncil" />
      </NeedsKey>
      <Code label="r/pqcouncil">{`payload := "approve|" + strconv.Itoa(c) + "|" + strconv.Itoa(p) + "|" + pr.text
_, key := pqid.Authorize(cross(cur), id, deadline, payload, sig)
pr.approvals.Set(id, key)
if pr.approvals.Size() >= cl.threshold { pr.passedAt = runtime.ChainHeight() }`}</Code>
    </Plate>
  );
}

// ---------------------------------------------------------------- Admin

export function Admin() {
  const { ident, signer } = useIdentity();
  const call = useSignedCall();
  const [msg, setMsg] = useState('hello pq');
  const [state, setState] = useState<{ admin: string; message: string } | null>(null);

  async function set() {
    if (!ident || !signer) return;
    mock().previewSetAdmin(ident.id);
    await call.run(setMessageSpec(config.realms, ident.id, msg, await deadlineFromNow(client)), signer);
    setState(mock().configState());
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
            <code>SetMessage</code> 55.0 M, <code>OfferAdmin</code> 55.5 M, <code>AcceptAdmin</code> 56.5 M
            gas. After the handover, the old admin's valid signature failed in its block (docs/e2e-gnodev.md,
            step 14).
          </Note>
          <Note label="Deploy">
            <code>r/pqconfig</code>'s first admin is set once by <code>Init</code>, which only the deploying
            account may call. Every admin payload names the role, <code>config</code>.
            {isPreview
              ? ' The preview sets it to your identity.'
              : ' This plate is shown as code only on a chain.'}
          </Note>
        </>
      }
    >
      <p>
        <code>p/pqadmin</code> is a package any realm can embed: the admin is an identity, each admin action
        is signed, and a handover needs an offer by the current admin and an acceptance signed by the new one.
      </p>
      <NeedsKey>
        {isPreview ? (
          <>
            <div className="form-grid">
              <label className="field">
                <span>Configuration message (one line, at most 140 bytes)</span>
                <input value={msg} maxLength={140} onChange={(e) => setMsg(e.target.value)} />
              </label>
              <div className="actions">
                <button type="button" className="btn btn-primary" onClick={set}>
                  Sign and set
                </button>
              </div>
              {state && (
                <p className="mono small">
                  admin {state.admin.slice(0, 14)}… · message “{state.message}”
                </p>
              )}
            </div>
            <FlowLog state={call.state} title="SetMessage · pqconfig.SetMessage via p/pqadmin" />
          </>
        ) : (
          <p className="muted">
            Not available against a chain in this round (not on the relayer's allowlist).
          </p>
        )}
      </NeedsKey>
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
