// Reads the realms' Render pages (markdown). Values in table cells are
// escaped by sanitize.TableCell / markdown.EscapeInline (a backslash before
// \ * _ [ ] ( ) ~ > - + . ! ` # < & and |); links are [ShortID](/r/...:<full ID>).

export type Cell = { text: string; link?: string };

/** Undoes markdown.EscapeInline (and TableCell's \|). */
export const unescapeMd = (s: string): string => s.replace(/\\(.)/g, '$1');

function splitRow(line: string): string[] | null {
  const t = line.trim();
  if (!t.startsWith('|') || !t.endsWith('|')) return null;
  const cells: string[] = [];
  let cur = '';
  for (let i = 1; i < t.length; i++) {
    const c = t[i];
    if (c === '\\' && i + 1 < t.length) {
      cur += c + t[i + 1];
      i++;
    } else if (c === '|') {
      cells.push(cur.trim());
      cur = '';
    } else cur += c;
  }
  return cells;
}

function cell(raw: string): Cell {
  const m = /^\[((?:[^\]\\]|\\.)*)\]\(([^)]*)\)$/.exec(raw);
  if (m) return { text: unescapeMd(m[1]), link: m[2] };
  const code = /^`([^`]*)`$/.exec(raw);
  if (code) return { text: code[1] };
  return { text: unescapeMd(raw) };
}

export type Table = { header: string[]; rows: Cell[][] };

/** Every GFM table on the page, in order. */
export function tables(md: string): Table[] {
  const out: Table[] = [];
  const lines = md.split('\n');
  for (let i = 0; i + 1 < lines.length; i++) {
    const head = splitRow(lines[i]);
    if (!head || !/^\|(\s*:?-+:?\s*\|)+\s*$/.test(lines[i + 1].trim())) continue;
    const rows: Cell[][] = [];
    let j = i + 2;
    for (; j < lines.length; j++) {
      const r = splitRow(lines[j]);
      if (!r) break;
      rows.push(r.map(cell));
    }
    out.push({ header: head, rows });
    i = j - 1;
  }
  return out;
}

/** The full ID behind a [ShortID](/r/...:<ID>) link, or the cell text. */
export function idOf(c: Cell): string {
  if (c.link) {
    const target = c.link.slice(c.link.lastIndexOf(':') + 1).replace(/^id\//, '');
    if (/^(pq1[0-9a-f]{64}|g1[0-9a-z]{38})$/.test(target)) return target;
  }
  return c.text;
}

const tableWith = (md: string, first: string) => tables(md).find((t) => t.header[0] === first);

/** Two-column "| | |" tables as a map (vault identity page, pqconfig, pqid page). */
export function keyValues(md: string): Record<string, string> {
  const kv: Record<string, string> = {};
  for (const t of tables(md)) {
    if (t.header.length !== 2 || t.header.some((h) => h !== '')) continue;
    for (const r of t.rows) if (r.length === 2) kv[r[0].text] = r[1].text;
  }
  return kv;
}

// ---- pqboard ----

/** One board row; `n` is the post number pqboard.PostMessage takes (null on a page without that column). */
export type BoardRow = { height: number; id: string; key: string; text: string; n: number | null };

export function parseBoard(md: string): BoardRow[] {
  const t = tableWith(md, 'height');
  if (!t || !t.header[1]?.startsWith('author')) return [];
  const post = t.header.indexOf('post');
  return t.rows.map((r) => ({
    height: Number(r[0].text),
    id: idOf(r[1]),
    key: r[2].text,
    text: r[3].text,
    n: post >= 0 && r[post] ? Number(r[post].text) : null,
  }));
}

// ---- pqnotary ----

export type Attestation = { height: number; id: string; key: string; hash: string; note: string };

export function parseNotary(md: string): Attestation[] {
  const t = tableWith(md, 'height');
  if (!t || !t.header[1]?.startsWith('identity')) return [];
  return t.rows.map((r) => ({
    height: Number(r[0].text),
    id: idOf(r[1]),
    key: r[2].text,
    hash: r[3].link ? r[3].link.slice(r[3].link.lastIndexOf('/') + 1) : r[3].text,
    note: r[4]?.text ?? '',
  }));
}

// ---- pqcouncil ----

export type CouncilView = {
  title: string;
  status: string;
  threshold: string;
  members: { id: string; status: string; confirmed: string }[];
  proposals: { n: number; approvals: string; text: string }[];
};

export function parseCouncil(md: string): CouncilView | null {
  const title = /^# (.+)$/m.exec(md)?.[1] ?? '';
  if (!title.startsWith('Council ')) return null;
  const status = /Status: \*\*(.+?)\*\*/.exec(md)?.[1] ?? '';
  const threshold = /Threshold (\d+ of \d+)/.exec(md)?.[1] ?? '';
  const members = (tableWith(md, 'member')?.rows ?? []).map((r) => ({
    id: idOf(r[0]),
    status: r[1].text,
    confirmed: r[2].text,
  }));
  const proposals = (tableWith(md, '#')?.rows ?? []).map((r) => ({
    n: Number(r[0].text),
    approvals: r[2].text,
    text: r[3].text,
  }));
  return { title, status, threshold, members, proposals };
}

// ---- pqid identity page ----

export type Activity = { height: number; action: string; realm: string; nonce: number; key: string };

/** The "Recent activity" table of a pqid identity page. */
export function parseActivity(md: string): Activity[] {
  const t = tableWith(md, 'height');
  if (!t || t.header[1] !== 'action') return [];
  return t.rows.map((r) => ({
    height: Number(r[0].text),
    action: r[1].text,
    realm: r[3].text,
    nonce: Number(r[4].text),
    key: r[5].text,
  }));
}
