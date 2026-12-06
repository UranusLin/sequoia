// Display state of each part of the cross-section, derived from a trace.
import { firstDivergence, type StageName, type Trace } from './slhTrace';

const ROMAN = ['I', 'II', 'III', 'IV', 'V', 'VI', 'VII'];

export type StageState = 'blank' | 'inked' | 'computed' | 'diverged';

export function stageStates(trace: Trace | null, reference?: Trace | null) {
  const names: StageName[] = ['digest', 'core', ...ROMAN.map((_, i) => `ring${i}` as StageName), 'bark'];
  const st = {} as Record<StageName, StageState>;
  if (!trace || !trace.ok) {
    names.forEach((n) => (st[n] = 'blank'));
    return { st, divergence: null as StageName | null, names };
  }
  if (trace.valid) {
    names.forEach((n) => (st[n] = 'inked'));
    return { st, divergence: null, names };
  }
  const div = reference ? firstDivergence(trace, reference) : null;
  if (div) {
    let past = false;
    for (const n of names) {
      if (n === div) {
        st[n] = 'diverged';
        past = true;
      } else st[n] = past ? 'blank' : 'inked';
    }
    return { st, divergence: div, names };
  }
  names.forEach((n) => (st[n] = n === 'bark' ? 'diverged' : 'computed'));
  return { st, divergence: 'bark' as StageName, names };
}
