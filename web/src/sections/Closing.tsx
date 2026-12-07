import { useState } from 'react';
import { realmSnippet } from '../content/snippet';
import { Code, Note, Plate } from '../components/ui';

export function UseIt() {
  const [copied, setCopied] = useState(false);
  return (
    <Plate
      id="use"
      numeral="IX"
      name="Adoption"
      title="Use it in your realm"
      margin={
        <>
          <Note label="Rule">
            Fixed fields first, free text last, so a <code>|</code> in the text cannot forge another field.
            pqid length-prefixes the whole payload.
          </Note>
          <Note label="Signing">
            <code>tools/pqsign call</code> fetches the digest, checks every field and the exact payload,
            signs, and prints or submits the gnokey command. Anyone can submit.
          </Note>
          <Note label="Source">Copied from README.md; a test fails if the two differ.</Note>
        </>
      }
    >
      <p>
        Build a payload that says exactly what is being authorised, call <code>Authorize</code>, then act.
        Offer a digest helper so clients never build the message. <code>Authorize</code> panics unless the
        identity's key signed that payload for your realm, at your realm's next nonce, before the deadline.
      </p>
      <div className="copy-wrap">
        <Code label="your realm">{realmSnippet}</Code>
        <button
          type="button"
          className="btn btn-quiet copy-btn"
          onClick={() => navigator.clipboard?.writeText(realmSnippet).then(() => setCopied(true))}
        >
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
      <p>
        For admin powers, embed <code>p/pqadmin</code> as <code>r/pqconfig</code> does (Plate VII). Deploy
        order: <code>p/slhdsa</code>, <code>r/pqid</code>, then the realms that call it.
      </p>
    </Plate>
  );
}

const limits: [string, string][] = [
  [
    'What is post-quantum here',
    "The authorisation: a realm that calls Authorize acts only on an SLH-DSA signature, a hash-based scheme whose security rests on SHA-256. What is not: the transaction itself is still signed by a secp256k1 or ed25519 account key (the relayer's, or yours). That key can submit, but it cannot authorise anything a pqid identity controls.",
  ],
  [
    'Not audited',
    'Conformance rests on the tests: the full NIST ACVP sigVer sets for 128s and 128f, CIRCL signatures, 50 single-bit flips and 28 deliberate mutants. No external review. Verification handles only public data, so no attempt at constant time is made.',
  ],
  [
    'Key loss is permanent',
    'Losing the key, or revoking it, is irreversible. Vault funds, admin roles and council seats held by that identity stay where they are for good. There is no recovery path by design.',
  ],
  [
    'Gas',
    'About 51–59 M gas for each call that verifies one signature, 93–96 M for a rotation (two signatures). A failed signature still costs its submitter about 50 M. Measured on gnodev, one run, Gno v1.8.1.',
  ],
  [
    'Spam',
    "A standalone identity costs only the gas of its registration. The board's cooldown is per identity, so many identities post in parallel. A public relayer needs its own policy: rate limits, budgets, or fees.",
  ],
  [
    'Testnet only',
    'Tested with gno test, gnodev and a local gnoland node; running on the Onyx testnet since 2026-12-07, where registration, the board, the notary and the vault have been exercised, plus one scripted run each of key rotation, revocation, a council proposal and an admin handover. Only SLH-DSA-SHA2-128s and -128f: the 192- and 256-bit sets need SHA-512, which Gno lacks.',
  ],
  [
    'This site',
    'Keys are kept in browser storage under a passphrase: demo-grade custody, not a wallet. Without a configured chain the site runs an offline preview that simulates the realms; it says so on every result.',
  ],
];

export function Limits() {
  return (
    <Plate
      id="limits"
      numeral="X"
      name="Limits"
      title="What this does not do"
      margin={
        <>
          <Note label="Sources">README.md, “Limits and open risks”; docs/design.md; docs/e2e-gnodev.md.</Note>
        </>
      }
    >
      <dl className="limits">
        {limits.map(([k, v], i) => (
          <div key={k}>
            <dt>
              <span className="mono limit-n">{String(i + 1).padStart(2, '0')}</span>
              {k}
            </dt>
            <dd>{v}</dd>
          </div>
        ))}
      </dl>
    </Plate>
  );
}
