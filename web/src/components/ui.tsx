import { useState, type ReactNode } from 'react';
import { shortenId } from '../lib/ids';

export function Plate({
  id,
  numeral,
  name,
  title,
  children,
  margin,
}: {
  id: string;
  numeral: string;
  name: string;
  title: ReactNode;
  children: ReactNode;
  margin?: ReactNode;
}) {
  return (
    <section className="plate" id={id} aria-labelledby={`${id}-title`}>
      <header className="plate-head">
        <p className="label">
          Plate {numeral} · {name}
        </p>
        <h2 id={`${id}-title`}>{title}</h2>
      </header>
      <div className="plate-body">
        <div className="plate-main">{children}</div>
        {margin && <aside className="margin">{margin}</aside>}
      </div>
    </section>
  );
}

export function Note({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="note">
      <p className="label">{label}</p>
      <div className="note-body">{children}</div>
    </div>
  );
}

export function Fig({ n, children }: { n: string; children: ReactNode }) {
  return (
    <p className="fig-caption">
      <span className="label">Fig. {n}</span> {children}
    </p>
  );
}

export function Code({ children, label, wrap }: { children: string; label?: string; wrap?: boolean }) {
  return (
    <figure className={`code ${wrap ? 'code-wrap' : ''}`}>
      {label && <figcaption className="label">{label}</figcaption>}
      <pre>
        <code>{children}</code>
      </pre>
    </figure>
  );
}

/** A button that copies `text` to the clipboard and says so. */
export function CopyButton({ text, label = 'copy' }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="copy"
      aria-label={`${label}: ${text.length > 80 ? `${text.slice(0, 40)}…` : text}`}
      onClick={() => {
        navigator.clipboard?.writeText(text).then(
          () => {
            setDone(true);
            window.setTimeout(() => setDone(false), 1500);
          },
          () => setDone(false),
        );
      }}
    >
      {done ? 'copied' : label}
    </button>
  );
}

/** An identity: abbreviated in tables (full ID on hover and in the copy), or in full with `full`. */
export function Id({ id, full }: { id: string; full?: boolean }) {
  return (
    <span className="id">
      <span className={`mono ${full ? 'wrap' : ''}`} title={id}>
        {full ? id : shortenId(id)}
      </span>
      <CopyButton text={id} />
    </span>
  );
}
