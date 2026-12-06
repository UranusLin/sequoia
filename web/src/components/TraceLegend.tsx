// The text equivalent of the cross-section, and its key.
import { shortHex } from '../lib/bytes';
import type { Trace } from '../crypto/slhTrace';
import { stageStates, type StageState } from '../crypto/stages';

const ROMAN = ['I', 'II', 'III', 'IV', 'V', 'VI', 'VII'];
const word: Record<StageState, string> = {
  inked: 'computed',
  computed: 'computed, unconfirmed',
  diverged: 'diverges here',
  blank: 'not reached',
};

export function TraceLegend({
  trace,
  reference,
  compact,
}: {
  trace: Trace | null;
  reference?: Trace | null;
  compact?: boolean;
}) {
  if (!trace) return null;
  if (!trace.ok) return <p className="trace-error">Not verified: {trace.error}.</p>;
  const { st } = stageStates(trace, reference);
  const rows = [
    {
      k: 'pith',
      name: 'Digest',
      what: 'H_msg of R, the key and the message: picks the FORS leaves and the hypertree path',
      hashes: trace.digest.hashes,
      bytes: '0–15 (R)',
      out: shortHex(trace.digest.md),
      state: st.digest,
    },
    {
      k: 'core',
      name: 'Core',
      what: 'FORS: 14 trees of height 12, one leaf and a 12-node path each',
      hashes: trace.core.hashes,
      bytes: `${trace.core.range[0]}–${trace.core.range[1] - 1}`,
      out: shortHex(trace.core.out),
      state: st.core,
    },
    ...trace.rings.map((r, i) => ({
      k: `ring${i}`,
      name: `Ring ${ROMAN[i]}`,
      what: `Layer ${i}: 35 WOTS+ chains (${r.chainSteps} steps) and a 9-node Merkle path, tree ${r.idxTree}, leaf ${r.idxLeaf}`,
      hashes: r.hashes,
      bytes: `${r.wotsRange[0]}–${r.authRange[1] - 1}`,
      out: shortHex(r.out),
      state: st[`ring${i}`],
    })),
    {
      k: 'bark',
      name: 'Bark',
      what: trace.bark.match
        ? 'PK.root: the last ring equals the public key root'
        : `PK.root ${shortHex(trace.bark.expected)} does not equal the computed root`,
      hashes: 0,
      bytes: 'public key 16–31',
      out: shortHex(trace.bark.computed),
      state: st.bark,
    },
  ];
  return (
    <table className={`legend ${compact ? 'legend-compact' : ''}`}>
      <caption className="sr-only">
        Verification trace, from the core outward.{' '}
        {trace.valid ? 'The signature is valid.' : 'The signature is not valid.'} {trace.totalHashes} SHA-256
        calls in total.
      </caption>
      <thead>
        <tr>
          <th scope="col">Part</th>
          {!compact && <th scope="col">What it is</th>}
          <th scope="col" className="num">
            Hashes
          </th>
          {!compact && (
            <th scope="col" className="col-bytes">
              Sig. bytes
            </th>
          )}
          <th scope="col">Output</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.k} className={`lg-${r.state}`}>
            <th scope="row">
              <span className="lg-swatch" aria-hidden="true" />
              {r.name}
              <span className="sr-only">: {word[r.state]}</span>
            </th>
            {!compact && <td>{r.what}</td>}
            <td className="num mono">{r.hashes ? r.hashes.toLocaleString('en-US') : '–'}</td>
            {!compact && <td className="mono col-bytes">{r.bytes}</td>}
            <td className="mono nowrap">{r.state === 'blank' ? '·' : r.out}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
