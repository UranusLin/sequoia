// The cross-section: an SLH-DSA-SHA2-128s verification drawn as a tree.
// Pith: the message digest. Heartwood: the FORS core, 14 trees drawn as 14
// medullary rays whose length is the leaf index the digest selected. Rings
// I-VII: the 7 hypertree layers; each ring's width is proportional to the
// hashes that layer took, and its outline adds a distortion taken from the
// bytes of the root that layer produced, so every boundary inherits the shape
// of the ones inside it, as growth rings do. Bark: PK.root. The eccentricity
// comes from the digest. Every state comes from a Trace of the real bytes.
import { useEffect, useMemo, useState } from 'react';
import type { StageName, Trace } from '../crypto/slhTrace';
import { stageStates } from '../crypto/stages';

const C = 300;
const CORE_R = 54;
const RINGS_OUT = 248;
const BARK_OUT = 284;
const MAX_R = 292; // the measurement rule extends 16 beyond the bark; viewBox half-width is 310
const ROMAN = ['I', 'II', 'III', 'IV', 'V', 'VI', 'VII'];
const STEPS = 180;
const TAU = Math.PI * 2;

type Shape = (theta: number) => number;

/** Four harmonics from 16 bytes; roughly in [-1, 1]. */
function harmonic(bytes: Uint8Array | null): Shape {
  if (!bytes) return () => 0;
  const terms = [0, 1, 2, 3].map((k) => ({
    a: bytes[k * 4] / 255 - 0.5,
    ph: (bytes[k * 4 + 1] / 255) * TAU,
    f: k + 2,
    w: 1 / (k + 1),
  }));
  return (t) => terms.reduce((s, x) => s + x.a * x.w * Math.sin(x.f * t + x.ph), 0);
}

/** Boundary shapes, inside out: core edge, ring I..VII outer edges, bark. */
function boundaries(radii: number[], layers: (Uint8Array | null)[], digest: Uint8Array | null): Shape[] {
  const ecc = digest ? 0.04 + 0.09 * (digest[0] / 255) : 0;
  const phi = digest ? (digest[1] / 255) * TAU : 0;
  const hs = layers.map(harmonic);
  return radii.map((R, i) => (t) => {
    let d = 0;
    for (let j = 0; j <= i; j++) d += hs[j](t);
    return R * (1 + ecc * Math.cos(t - phi)) + d * (5 + i * 0.6);
  });
}

function pathOf(shape: Shape): string {
  let p = '';
  for (let i = 0; i <= STEPS; i++) {
    const t = (i / STEPS) * TAU;
    const r = shape(t);
    p += `${i ? 'L' : 'M'}${(C + r * Math.cos(t)).toFixed(2)},${(C + r * Math.sin(t)).toFixed(2)}`;
  }
  return p + 'Z';
}

function useReveal(total: number, key: unknown, enabled: boolean) {
  const [n, setN] = useState(0);
  const reduce =
    typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
  const run = enabled && !reduce;
  useEffect(() => {
    if (!run) return;
    let i = 0;
    let id = 0;
    const tick = () => {
      setN(i);
      if (i++ < total) id = window.setTimeout(tick, i === 1 ? 160 : 240);
    };
    id = window.setTimeout(tick, 0);
    return () => window.clearTimeout(id);
  }, [total, key, run]);
  return run ? n : total;
}

type Props = {
  trace: Trace | null;
  reference?: Trace | null;
  /** Change to replay the inking. */
  playKey?: unknown;
  animate?: boolean;
  title: string;
  className?: string;
};

export function CrossSection({ trace, reference, playKey, animate = true, title, className }: Props) {
  const { st, names } = useMemo(() => stageStates(trace, reference), [trace, reference]);
  const shown = useReveal(names.length, playKey ?? trace, animate && !!trace?.ok);
  const t = trace && trace.ok ? trace : null;

  const geo = useMemo(() => {
    const weights = t ? t.rings.map((r) => r.hashes) : ROMAN.map(() => 1);
    const sum = weights.reduce((a, b) => a + b, 0);
    const radii = weights.reduce<number[]>(
      (acc, w) => [...acc, acc[acc.length - 1] + ((RINGS_OUT - CORE_R) * w) / sum],
      [CORE_R],
    );
    radii.push(BARK_OUT);
    const layers = t ? [t.core.out, ...t.rings.map((r) => r.out), t.bark.expected] : radii.map(() => null);
    const raw = boundaries(radii, layers, t ? t.digest.out : null);
    // Scale down if the eccentric, wobbly bark would leave the drawing area.
    let max = 0;
    for (let i = 0; i < STEPS; i++) max = Math.max(max, raw[raw.length - 1]((i / STEPS) * TAU));
    const k = Math.min(1, MAX_R / max);
    const shapes: Shape[] = raw.map((f) => (th) => f(th) * k);
    return { shapes, paths: shapes.map(pathOf) };
  }, [t]);

  const vis = (i: number) => i < shown;
  const cls = (name: StageName, i: number) => `cs-${st[name]}${vis(i) ? ' cs-on' : ''}`;
  const { shapes, paths } = geo;

  const rays = t
    ? t.core.trees.map((tr, i) => {
        const ang = (i / 14) * TAU - Math.PI / 2;
        const len = 10 + (tr.index / 4095) * (shapes[0](ang) - 16);
        return { x2: C + len * Math.cos(ang), y2: C + len * Math.sin(ang) };
      })
    : [];

  const rule = -Math.PI / 5; // the measurement radius
  const ux = Math.cos(rule);
  const uy = Math.sin(rule);
  const at = (r: number, off = 0) => [C + ux * r - uy * off, C + uy * r + ux * off] as const;

  return (
    <svg
      className={`cross-section ${className ?? ''}`}
      viewBox="-10 -10 620 620"
      role="img"
      aria-label={title}
    >
      <defs>
        <pattern id="hatch" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <rect width="7" height="7" fill="var(--paper)" />
          <line x1="0" y1="0" x2="0" y2="7" stroke="var(--bark)" strokeWidth="2.4" />
        </pattern>
      </defs>

      {/* Bark: PK.root */}
      <g className={cls('bark', 9)} data-stage="bark">
        <path className="cs-bark-band" d={paths[8] + paths[7]} fillRule="evenodd" />
        <path className="cs-line" d={paths[8]} pathLength={1} />
      </g>

      {/* Rings: hypertree layers 0..6, inside out */}
      {ROMAN.map((_, i) => (
        <g key={i} className={cls(`ring${i}` as StageName, i + 2)} data-stage={`ring${i}`}>
          <path
            className={`cs-band ${i % 2 ? 'cs-band-late' : ''}`}
            d={paths[i + 1] + paths[i]}
            fillRule="evenodd"
          />
          <path className="cs-line" d={paths[i + 1]} pathLength={1} />
        </g>
      ))}

      {/* Core: FORS, 14 trees as medullary rays */}
      <g className={cls('core', 1)} data-stage="core">
        <path className="cs-core" d={paths[0]} />
        {rays.map((r, i) => (
          <line key={i} className="cs-ray" x1={C} y1={C} x2={r.x2} y2={r.y2} />
        ))}
      </g>

      {/* Pith: the message digest */}
      <g className={cls('digest', 0)} data-stage="digest">
        <circle className="cs-pith" cx={C} cy={C} r={5} />
      </g>

      {/* Measurement radius, ticked at each boundary, rings numbered */}
      <g className="cs-rule" aria-hidden="true">
        <line x1={C} y1={C} x2={at(shapes[8](rule) + 16)[0]} y2={at(shapes[8](rule) + 16)[1]} />
        {shapes.map((sh, i) => {
          const r = sh(rule);
          const [x1, y1] = at(r, -5);
          const [x2, y2] = at(r, 5);
          return <line key={i} x1={x1} y1={y1} x2={x2} y2={y2} />;
        })}
        {ROMAN.map((n, i) => {
          const [x, y] = at((shapes[i](rule) + shapes[i + 1](rule)) / 2, 13);
          return (
            <text key={n} x={x} y={y} className="cs-num">
              {n}
            </text>
          );
        })}
      </g>
    </svg>
  );
}
