// Jumps from a link (the plate index, the hero's button) to a plate and holds
// the plate in place while plates above it load chain data and change height,
// which would otherwise leave it short of its place. The hold re-places the
// plate only when the plate itself has moved in the document (content above it
// changed height); content growing inside or below it, such as a flow log,
// does nothing. The hold ends after a few seconds, or as soon as the reader
// presses a key, touches, clicks, turns the wheel or moves focus elsewhere. A
// scroll event alone never ends it: the browser's scroll anchoring scrolls the
// window too, at any time, and only an input event tells the reader's scroll
// apart. Until the hold ends, the plate jumped to counts as the one in view
// (jumpTarget), even if it is too short to reach the line the plate index
// otherwise marks by.

export type ClickLike = {
  button: number;
  metaKey: boolean;
  ctrlKey: boolean;
  shiftKey: boolean;
  altKey: boolean;
  defaultPrevented: boolean;
};

/** A plain primary click; with a modifier the browser opens a tab or window, and the page stays put. */
export function isPlainClick(e: ClickLike): boolean {
  return e.button === 0 && !e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey && !e.defaultPrevented;
}

// mousedown and touchmove as well: a press on a classic scrollbar, or a drag that began before the jump,
// reaches the window as one of these where pointerdown or touchstart does not.
const READER_INPUT = ['wheel', 'touchstart', 'touchmove', 'keydown', 'pointerdown', 'mousedown'] as const;
export const HOLD_MS = 4000;

let target: string | null = null;
let stopCurrent: ((why: 'reader' | 'timeout' | 'next') => void) | null = null;
const listeners = new Set<() => void>();
const notify = () => listeners.forEach((f) => f());

/** The plate last jumped to, until the reader scrolls or acts on their own, or the hold ends. */
export function jumpTarget(): string | null {
  return target;
}

/** Called when jumpTarget() changes because of a jump or the reader. */
export function onJumpChange(f: () => void): () => void {
  listeners.add(f);
  return () => void listeners.delete(f);
}

export function jump(id: string): void {
  stopCurrent?.('next');
  const el = document.getElementById(id);
  if (!el) {
    // Nothing to jump to: no plate is held or marked as jumped to.
    if (target !== null) {
      target = null;
      notify();
    }
    return;
  }
  target = id;
  const smooth = !window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  // The plate's position in the document (not in the window: scrolling does not change it).
  const docTop = () => el.getBoundingClientRect().top + window.scrollY;
  let placedAt = 0;
  const place = () => {
    placedAt = docTop();
    el.scrollIntoView({ behavior: smooth ? 'smooth' : 'auto', block: 'start' });
  };
  const ro =
    typeof ResizeObserver === 'undefined'
      ? null
      : new ResizeObserver(() => {
          if (Math.abs(docTop() - placedAt) > 1) place();
        });
  const onInput = () => stop('reader');
  const onFocus = (e: FocusEvent) => {
    const t = e.target;
    // Focus inside the plate itself or the plate index is part of the jump, not the reader leaving.
    if (!(t instanceof Element) || el.contains(t) || t.closest('nav')) return;
    stop('reader');
  };
  const hold = window.setTimeout(() => stop('timeout'), HOLD_MS);
  function stop(why: 'reader' | 'timeout' | 'next') {
    ro?.disconnect();
    clearTimeout(hold);
    for (const ev of READER_INPUT) window.removeEventListener(ev, onInput);
    window.removeEventListener('focusin', onFocus);
    if (stopCurrent === stop) stopCurrent = null;
    if (why === 'next' || target !== id) return;
    target = null;
    // When the hold runs out, the plate index keeps its mark until the reader next scrolls (no jump in
    // the mark without the reader doing anything); when the reader acts, it updates at once.
    if (why === 'reader') notify();
  }
  stopCurrent = stop;
  // The click that started this jump has had its pointerdown and keydown already, so these listen at once.
  for (const ev of READER_INPUT) window.addEventListener(ev, onInput, { passive: true });
  window.addEventListener('focusin', onFocus);
  place();
  ro?.observe(document.body);
  notify();
}

/** onClick for a link to `#id`: jumps on a plain click and leaves the browser's default (the hash) alone. */
export function onJumpClick(id: string, then?: () => void) {
  return (e: ClickLike) => {
    if (!isPlainClick(e)) return;
    jump(id);
    then?.();
  };
}
