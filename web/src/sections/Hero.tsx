import { useMemo } from 'react';
import { isPreview } from '../chain';
import fixtures from '../fixtures/realm-fixtures.json';
import { fromB64, utf8 } from '../lib/bytes';
import { PQID_CONTEXT } from '../lib/message';
import { onJumpClick } from '../lib/jump';
import { traceVerify } from '../crypto/slhTrace';
import { CrossSection } from '../components/CrossSection';
import { TraceLegend } from '../components/TraceLegend';

const fx = fixtures.sigs['pqboard/k4_p0'];
const key = fixtures.keys.k4;

export function Hero() {
  const trace = useMemo(
    () => traceVerify(fromB64(key.pk), fromB64(fx.msg), fromB64(fx.sig), utf8(PQID_CONTEXT)),
    [],
  );
  return (
    <section className="hero" id="top" aria-labelledby="hero-title">
      <div className="hero-head">
        <p className="label">Plate I · Sequoia · a survey of one verification</p>
        <h1 id="hero-title">
          {/* Phrases never break inside, so the lines read naturally at every width. */}
          <span className="nw">Any Gno.land realm</span> <span className="nw">can require a</span>{' '}
          <span className="nw">
            <em>post-quantum</em> signature
          </span>{' '}
          <span className="nw">before it acts.</span>
        </h1>
      </div>
      <div className="hero-body">
        <p className="lede">
          Sequoia verifies SLH-DSA (FIPS 205) signatures on chain, in pure Gno. A registry realm holds
          post-quantum identities; other realms make one call, <code>pqid.Authorize</code>, and it panics
          unless the identity's key signed exactly this request for exactly that realm. The key needs no
          account: anyone can relay its signed actions.
        </p>
        <p className="hero-cta">
          <a
            className="btn btn-primary"
            href="#board"
            data-testid="hero-quickrun"
            onClick={onJumpClick('board', () => window.dispatchEvent(new Event('sequoia:quickrun')))}
          >
            Try it now, no wallet
          </a>
          <span className="small">
            One click makes a key in this tab, registers it and posts to a board realm
            {isPreview
              ? ' (simulated in this offline preview).'
              : ' on the Onyx testnet. About half a minute.'}
          </span>
        </p>
        <dl className="facts">
          <div>
            <dt>signature</dt>
            <dd>
              7,856 <span>bytes</span>
            </dd>
            <p className="src">SLH-DSA-SHA2-128s, FIPS 205 Table 2</p>
          </div>
          <div>
            <dt>public key</dt>
            <dd>
              32 <span>bytes</span>
            </dd>
            <p className="src">PK.seed and PK.root</p>
          </div>
          <div>
            <dt>one signed post</dt>
            <dd>
              56.7 <span>M gas</span>
            </dd>
            <p className="src">
              measured on a local chain: gnodev, Gno v1.8.1, one run (docs/e2e-gnodev.md). The verification
              alone is about 38.9 M in <code>gno test</code>.
            </p>
          </div>
        </dl>
      </div>
      <figure className="hero-figure">
        <CrossSection
          trace={trace}
          title="Cross-section of an SLH-DSA verification: a core of 14 FORS trees, seven rings for the seven hypertree layers, and a bark that matches the public key root."
        />
        <figcaption>
          <span className="label">Fig. 1 · Specimen {key.id.slice(0, 9)}…</span> A board post from the
          repository's signed fixtures, verified in this page as you loaded it. Core: 14 FORS trees (each
          ray's length is the leaf the digest picked). Rings I–VII: the 7 hypertree layers, widths in
          proportion to the hashes each took. Bark: the public key root, which the last ring must equal.
        </figcaption>
      </figure>
      <details className="hero-legend" open>
        <summary>
          Read the section ring by ring ({trace.ok ? trace.totalHashes.toLocaleString('en-US') : 0} SHA-256
          calls)
        </summary>
        <TraceLegend trace={trace} />
      </details>
    </section>
  );
}
