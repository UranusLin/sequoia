import { useEffect, useRef, useState } from 'react';
import { isPreview } from './chain';
import { LiveStatus } from './components/LiveStatus';
import { IdentityProvider } from './state/identity';
import { Hero } from './sections/Hero';
import { HowItWorks } from './sections/HowItWorks';
import { Board } from './sections/Board';
import { Admin, Council, Notary, Vault } from './sections/Realms';
import { Verify } from './sections/Verify';
import { Limits, UseIt } from './sections/Closing';

const nav: [string, string, string][] = [
  ['I', 'top', 'Section'],
  ['II', 'how', 'Method'],
  ['III', 'board', 'Board'],
  ['IV', 'vault', 'Vault'],
  ['V', 'notary', 'Notary'],
  ['VI', 'council', 'Council'],
  ['VII', 'admin', 'Admin'],
  ['VIII', 'verify', 'Verify'],
  ['IX', 'use', 'Use'],
  ['X', 'limits', 'Limits'],
];

// The plate index stays at the top of the window while the page scrolls and marks the plate in view.
function PlateNav() {
  const [current, setCurrent] = useState('top');
  const list = useRef<HTMLOListElement>(null);
  useEffect(() => {
    const els = nav.map(([, id]) => document.getElementById(id)).filter((e): e is HTMLElement => !!e);
    let frame = 0;
    const update = () => {
      frame = 0;
      // The plate whose top edge last passed a line a third of the way down the window.
      const line = window.innerHeight / 3;
      let id = els[0]?.id ?? 'top';
      for (const el of els) if (el.getBoundingClientRect().top <= line) id = el.id;
      // At the very end of the page the last plate may be too short to reach the line.
      if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2)
        id = els[els.length - 1]?.id ?? id;
      setCurrent(id);
    };
    const onScroll = () => {
      if (!frame) frame = requestAnimationFrame(update);
    };
    update();
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', onScroll);
    return () => {
      window.removeEventListener('scroll', onScroll);
      window.removeEventListener('resize', onScroll);
      if (frame) cancelAnimationFrame(frame);
    };
  }, []);
  // On a narrow window the index scrolls sideways: keep the current plate's entry in view.
  useEffect(() => {
    const box = list.current?.parentElement;
    const a = list.current?.querySelector<HTMLElement>('[aria-current]');
    if (!box || !a || box.scrollWidth <= box.clientWidth) return;
    box.scrollTo({ left: a.offsetLeft - (box.clientWidth - a.offsetWidth) / 2 });
  }, [current]);
  // Plates above the target load chain data and change height while the window is still travelling,
  // which leaves the target short of its place. For a few seconds after a jump, put it back whenever
  // the page's height changes, unless the reader has started scrolling on their own.
  const settle = useRef<() => void>(undefined);
  useEffect(() => () => settle.current?.(), []);
  const jump = (id: string) => {
    settle.current?.();
    const el = document.getElementById(id);
    if (!el || typeof ResizeObserver === 'undefined') return;
    const instant = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const place = () => el.scrollIntoView({ behavior: instant ? 'auto' : 'smooth', block: 'start' });
    const ro = new ResizeObserver(place);
    const stop = () => {
      ro.disconnect();
      clearTimeout(timer);
      for (const ev of ['wheel', 'touchstart', 'keydown', 'pointerdown'])
        window.removeEventListener(ev, stop);
      settle.current = undefined;
    };
    const timer = setTimeout(stop, 4000);
    // Not at once: the click that started this jump is itself a pointer event.
    setTimeout(() => {
      if (settle.current !== stop) return;
      for (const ev of ['wheel', 'touchstart', 'keydown', 'pointerdown'])
        window.addEventListener(ev, stop, { passive: true, once: true });
    }, 50);
    settle.current = stop;
    ro.observe(document.body);
  };
  return (
    <nav className="plates" aria-label="Plates">
      <ol ref={list}>
        {nav.map(([n, id, name]) => (
          <li key={id}>
            <a
              href={`#${id}`}
              aria-current={current === id ? 'location' : undefined}
              onClick={() => jump(id)}
            >
              <span className="mono">{n}</span> {name}
            </a>
          </li>
        ))}
      </ol>
    </nav>
  );
}

export function App() {
  return (
    <IdentityProvider>
      <a className="skip" href="#main">
        Skip to content
      </a>
      <header className="masthead">
        <a className="wordmark" href="#top">
          Sequoia
        </a>
        <p className="masthead-sub">post-quantum authorisation for Gno.land realms</p>
        {isPreview ? (
          <p className="netstate netstate-preview" role="status">
            <strong>Offline preview.</strong> No chain is configured: signing and verification are real, the
            realms are simulated in this page.
          </p>
        ) : (
          <LiveStatus />
        )}
      </header>
      <PlateNav />
      <main id="main">
        <Hero />
        <HowItWorks />
        <Board />
        <Vault />
        <Notary />
        <Council />
        <Admin />
        <Verify />
        <UseIt />
        <Limits />
      </main>
      <footer className="colophon">
        <p>
          Sequoia · a Gno.land hackathon entry · not audited · testnet only (Onyx). Set in Gloock, Schibsted
          Grotesk and Martian Mono, served from this site.
        </p>
      </footer>
    </IdentityProvider>
  );
}
