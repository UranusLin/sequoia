import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { isPlainClick } from './jump';

const click = (e: Partial<Parameters<typeof isPlainClick>[0]> = {}) => ({
  button: 0,
  metaKey: false,
  ctrlKey: false,
  shiftKey: false,
  altKey: false,
  defaultPrevented: false,
  ...e,
});

describe('jump links', () => {
  it('handle only a plain primary click; the browser keeps new-tab, new-window and download clicks', () => {
    expect(isPlainClick(click())).toBe(true);
    for (const k of ['metaKey', 'ctrlKey', 'shiftKey', 'altKey'] as const)
      expect(isPlainClick(click({ [k]: true }))).toBe(false);
    expect(isPlainClick(click({ button: 1 }))).toBe(false);
    expect(isPlainClick(click({ defaultPrevented: true }))).toBe(false);
  });
});

// The hold, in node: a window, a document and a ResizeObserver just large enough for jump.ts. Positions are
// in px from the top of the document; the bar is 51 px tall, as on the page.
type Listener = (e: { target: unknown }) => void;

class FakeEl {
  constructor(
    public docTop: number,
    private parent: FakeEl | null = null,
    private nav = false,
  ) {}
  contains(n: unknown): boolean {
    for (let x = n as FakeEl | null; x; x = x.parent) if (x === this) return true;
    return false;
  }
  closest(sel: string) {
    return sel === 'nav' && this.nav ? this : null;
  }
  getBoundingClientRect() {
    return { top: this.docTop - win.scrollY };
  }
  scrollIntoView() {
    win.placed++;
    win.scrollY = this.docTop - 51;
  }
}

const win = {
  scrollY: 0,
  placed: 0,
  on: new Map<string, Set<Listener>>(),
  addEventListener(t: string, f: Listener) {
    if (!this.on.has(t)) this.on.set(t, new Set());
    this.on.get(t)!.add(f);
  },
  removeEventListener(t: string, f: Listener) {
    this.on.get(t)?.delete(f);
  },
  fire(t: string, target: unknown = null) {
    for (const f of [...(this.on.get(t) ?? [])]) f({ target });
  },
  count: () => [...win.on.values()].reduce((n, s) => n + s.size, 0),
  matchMedia: () => ({ matches: false }),
  setTimeout: (f: () => void, ms: number) => setTimeout(f, ms),
};

let observers: { cb: () => void; on: boolean }[] = [];
/** Layout changed: every connected ResizeObserver is called. */
const relayout = () => observers.filter((o) => o.on).forEach((o) => o.cb());

describe('the jump hold', () => {
  let plate: FakeEl;
  let inside: FakeEl;
  let elsewhere: FakeEl;
  let navLink: FakeEl;
  let j: typeof import('./jump');

  beforeEach(async () => {
    vi.useFakeTimers();
    win.scrollY = 0;
    win.placed = 0;
    win.on.clear();
    observers = [];
    plate = new FakeEl(2000);
    inside = new FakeEl(2100, plate);
    elsewhere = new FakeEl(900);
    navLink = new FakeEl(0, null, true);
    vi.stubGlobal('window', win);
    vi.stubGlobal('Element', FakeEl);
    vi.stubGlobal('document', {
      body: {},
      getElementById: (id: string) => ({ board: plate })[id] ?? null,
    });
    vi.stubGlobal(
      'ResizeObserver',
      class {
        o: { cb: () => void; on: boolean };
        constructor(cb: () => void) {
          this.o = { cb, on: false };
          observers.push(this.o);
        }
        observe() {
          this.o.on = true;
        }
        disconnect() {
          this.o.on = false;
        }
      },
    );
    vi.resetModules();
    j = await import('./jump');
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it('places the plate, and re-places it when content above it changes height', () => {
    const changed = vi.fn();
    j.onJumpChange(changed);
    j.jump('board');
    expect(j.jumpTarget()).toBe('board');
    expect(changed).toHaveBeenCalledTimes(1);
    expect(win.placed).toBe(1);
    plate.docTop += 300; // a plate above grew
    relayout();
    expect(win.placed).toBe(2);
    expect(win.scrollY).toBe(2300 - 51);
  });

  it('does not re-place the plate when content inside or below it grows (the quick run flow log)', () => {
    j.jump('board');
    win.scrollY += 120; // wherever the window is now, growth below the plate's top leaves it there
    relayout();
    relayout();
    expect(win.placed).toBe(1);
    expect(win.scrollY).toBe(2000 - 51 + 120);
  });

  it('a scroll event without reader input, 600 ms or 1500 ms after the click (scroll anchoring), keeps the hold', () => {
    j.jump('board');
    for (const at of [600, 900]) {
      vi.advanceTimersByTime(at);
      win.scrollY += 40; // the browser anchoring the scroll position after a change above
      win.fire('scroll');
      expect(j.jumpTarget()).toBe('board');
      plate.docTop += 200;
      relayout();
      expect(win.scrollY).toBe(plate.docTop - 51);
    }
    expect(win.placed).toBe(3);
  });

  for (const ev of ['wheel', 'touchstart', 'keydown', 'pointerdown'])
    it(`reader input (${ev}) ends the hold: a later change above no longer re-places the plate`, () => {
      const changed = vi.fn();
      j.onJumpChange(changed);
      j.jump('board');
      win.fire(ev);
      expect(j.jumpTarget()).toBeNull();
      expect(changed).toHaveBeenCalledTimes(2);
      plate.docTop += 300;
      relayout();
      expect(win.placed).toBe(1);
      expect(win.count()).toBe(0);
    });

  it('focus moving elsewhere ends the hold; focus inside the plate or the plate index does not', () => {
    j.jump('board');
    win.fire('focusin', inside);
    win.fire('focusin', navLink);
    expect(j.jumpTarget()).toBe('board');
    win.fire('focusin', elsewhere);
    expect(j.jumpTarget()).toBeNull();
    plate.docTop += 300;
    relayout();
    expect(win.placed).toBe(1);
  });

  it('after the hold time, releases every listener, the observer and the target', () => {
    const changed = vi.fn();
    j.onJumpChange(changed);
    j.jump('board');
    expect(win.count()).toBeGreaterThan(0);
    vi.advanceTimersByTime(j.HOLD_MS);
    expect(win.count()).toBe(0);
    expect(observers.every((o) => !o.on)).toBe(true);
    expect(j.jumpTarget()).toBeNull();
    // The plate index keeps its mark until the reader next scrolls.
    expect(changed).toHaveBeenCalledTimes(1);
    plate.docTop += 300;
    relayout();
    expect(win.placed).toBe(1);
  });

  it('a jump to an element that is not there clears the earlier jump', () => {
    const changed = vi.fn();
    j.onJumpChange(changed);
    j.jump('board');
    j.jump('nowhere');
    expect(j.jumpTarget()).toBeNull();
    expect(changed).toHaveBeenCalledTimes(2);
    expect(win.count()).toBe(0);
    plate.docTop += 300;
    relayout();
    expect(win.placed).toBe(1);
  });
});
