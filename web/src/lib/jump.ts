// Jumps from a link (the plate index, the hero's button) to a plate and holds
// the plate in place while plates above it load chain data and change height,
// which would otherwise leave it short of its place. The hold ends after a few
// seconds, or as soon as the reader scrolls, presses a key, touches, clicks or
// moves focus elsewhere. Until the reader does any of that, the plate jumped to
// counts as the one in view (jumpTarget), even if it is too short to reach the
// line the plate index otherwise marks by.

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

const READER_INPUT = ['wheel', 'touchstart', 'keydown', 'pointerdown'] as const;
const HOLD_MS = 4000;
/** A scroll this long after the last one the page caused is the reader's. */
const QUIET_MS = 200;

let target: string | null = null;
let stopCurrent: ((byReader: boolean) => void) | null = null;
const listeners = new Set<() => void>();

/** The plate last jumped to, until the reader scrolls or acts on their own. */
export function jumpTarget(): string | null {
  return target;
}

/** Called when jumpTarget() changes. */
export function onJumpChange(f: () => void): () => void {
  listeners.add(f);
  return () => void listeners.delete(f);
}

export function jump(id: string): void {
  stopCurrent?.(false);
  const el = document.getElementById(id);
  if (!el) return;
  target = id;
  const smooth = !window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  // Whether the scroll events now arriving are the page's own (placing the plate, smooth or not).
  let ours = false;
  let quiet = 0;
  const settling = () => {
    clearTimeout(quiet);
    quiet = window.setTimeout(() => (ours = false), QUIET_MS);
  };
  const place = () => {
    ours = true;
    settling();
    el.scrollIntoView({ behavior: smooth ? 'smooth' : 'auto', block: 'start' });
  };
  const ro = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(place);
  const onInput = () => stop(true);
  const onScroll = () => (ours ? settling() : stop(true));
  const onFocus = (e: FocusEvent) => {
    const t = e.target;
    // Focus inside the plate itself or the plate index is part of the jump, not the reader leaving.
    if (!(t instanceof Element) || el.contains(t) || t.closest('nav')) return;
    stop(true);
  };
  const hold = window.setTimeout(() => ro?.disconnect(), HOLD_MS);
  function stop(byReader: boolean) {
    ro?.disconnect();
    clearTimeout(hold);
    clearTimeout(quiet);
    for (const ev of READER_INPUT) window.removeEventListener(ev, onInput);
    window.removeEventListener('scroll', onScroll);
    window.removeEventListener('focusin', onFocus);
    if (stopCurrent === stop) stopCurrent = null;
    if (byReader && target === id) {
      target = null;
      listeners.forEach((f) => f());
    }
  }
  stopCurrent = stop;
  // The click that started this jump has had its pointerdown and keydown already, so these listen at once.
  for (const ev of READER_INPUT) window.addEventListener(ev, onInput, { passive: true });
  window.addEventListener('scroll', onScroll, { passive: true });
  window.addEventListener('focusin', onFocus);
  place();
  ro?.observe(document.body);
  listeners.forEach((f) => f());
}

/** onClick for a link to `#id`: jumps on a plain click and leaves the browser's default (the hash) alone. */
export function onJumpClick(id: string, then?: () => void) {
  return (e: ClickLike) => {
    if (!isPlainClick(e)) return;
    jump(id);
    then?.();
  };
}
