import fixtures from '../fixtures/realm-fixtures.json';
import { fromB64, fromUtf8, toHex } from '../lib/bytes';
import { parseMessage, PQID_CONTEXT } from '../lib/message';
import { Code, Fig, Note, Plate } from '../components/ui';
import { authorizeSignature } from '../content/snippet';

const bytes = fromB64(fixtures.sigs['pqboard/k4_p0'].msg);
const msg = parseMessage(bytes);

const explain: Record<string, string> = {
  'chain ID': 'A signature for one chain is useless on another.',
  'pqid path': 'The registry realm, so a fork of pqid cannot reuse it.',
  action: 'Fixed by the function called: authorize, register, rotate…',
  'caller realm': 'Taken from the call stack, never from an argument.',
  identity: 'pq1… for a standalone key, g1… for an address.',
  epoch: 'Rotations so far: a signature made before a rotation never verifies after it.',
  key: 'SHA-256 of the current public key, fixed 32 bytes.',
  nonce: "This identity's next nonce in this realm.",
  deadline: 'Last block height at which it is accepted.',
  payload: 'What the realm says is being authorised.',
};

function value(name: string): string {
  switch (name) {
    case 'nonce':
      return msg.nonce.toString();
    case 'epoch':
      return msg.epoch.toString();
    case 'key':
      return toHex(msg.keyHash);
    case 'deadline':
      return msg.deadline.toString();
    case 'payload':
      return fromUtf8(msg.payload);
    default: {
      const f = msg.fields.find((x) => x.name === name)!;
      return fromUtf8(bytes.subarray(f.start + 4, f.end));
    }
  }
}

export function HowItWorks() {
  const total = bytes.length;
  return (
    <Plate
      id="how"
      numeral="II"
      name="Method"
      title="One call, and a message that names everything"
      margin={
        <>
          <Note label="Context string">
            Every pqid signature uses the SLH-DSA context <code>{PQID_CONTEXT}</code>. The same key signing
            anything else produces a signature that never verifies here.
          </Note>
          <Note label="Nonces">
            One counter per identity per calling realm. A signature prepared for the board is not spent by a
            vault withdrawal. Within one realm, pre-signed actions land in order.
          </Note>
          <Note label="Source">
            <code>r/pqid/message.gno</code>, <code>encodeMessage</code>. Pinned byte for byte by the realm's
            tests and by an independent encoder in <code>tools/fixturegen</code>.
          </Note>
        </>
      }
    >
      <p>
        A realm builds a payload that says what is being authorised, calls <code>Authorize</code>, then acts.
        If the signature is wrong, late, replayed or meant for another realm, the call panics and the
        transaction reverts before anything is written.
      </p>
      <Code label="r/pqid" wrap>
        {authorizeSignature}
      </Code>
      <p>
        The key signs the bytes below. Clients never assemble them: each realm has a <code>Digest…</code>{' '}
        helper that returns the exact message, and the signer decodes it and refuses unless every field is
        what was asked for. This site does the same.
      </p>

      <figure className="specimen-msg">
        <div className="bytebar" aria-hidden="true">
          {msg.fields.map((f) => (
            <span
              key={f.name}
              className={`bytebar-seg seg-${f.name.replace(/\s/g, '-')}`}
              style={{ flexGrow: f.end - f.start }}
            />
          ))}
        </div>
        <div className="bytebar-scale mono" aria-hidden="true">
          <span>0</span>
          <span>{total} bytes</span>
        </div>
        <table className="fields">
          <caption className="sr-only">Fields of a pqid authorize message for a board post</caption>
          <thead>
            <tr>
              <th scope="col">Field</th>
              <th scope="col">Bytes</th>
              <th scope="col">Value</th>
              <th scope="col">Why it is there</th>
            </tr>
          </thead>
          <tbody>
            {msg.fields.map((f) => (
              <tr key={f.name}>
                <th scope="row">
                  <span className={`swatch seg-${f.name.replace(/\s/g, '-')}`} aria-hidden="true" />
                  {f.name}
                </th>
                <td className="mono small">
                  {f.start}–{f.end - 1}
                  <span className="enc">
                    {f.lenPrefix
                      ? `lp · ${toHex(bytes.subarray(f.start, f.start + 4))}`
                      : f.name === 'key'
                        ? '32 bytes'
                        : 'u64be'}
                  </span>
                </td>
                <td className="mono wrap">{value(f.name) || <span className="muted">(empty)</span>}</td>
                <td className="small">{explain[f.name]}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <Fig n="2">
          The {total}-byte message behind Fig. 1, decoded from the fixture. lp(x) is a 4-byte big-endian
          length, then x, so no two field tuples encode to the same bytes.
        </Fig>
      </figure>
    </Plate>
  );
}
