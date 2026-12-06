import type { ReactNode } from 'react';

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
