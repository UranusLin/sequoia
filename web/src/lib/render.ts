// Reads the post table out of pqboard's Render output (markdown).
export type BoardRow = { height: number; id: string; key: string; text: string };

export function parseBoard(md: string): BoardRow[] {
  const rows: BoardRow[] = [];
  for (const line of md.split('\n')) {
    const m = /^\|\s*(\d+)\s*\|\s*\[([^\]]+)\]\(([^)]*)\)\s*\|\s*`([^`]*)`\s*\|\s?(.*?)\s?\|\s*$/.exec(line);
    if (!m) continue;
    const text = m[5]
      .replace(/\\\|/g, '|')
      .replace(/&lt;/g, '<')
      .replace(/&gt;/g, '>')
      .replace(/&amp;/g, '&')
      .replace(/\\(.)/g, '$1');
    // The link text is pqid.ShortID(id); the full ID is after the last ':' of the link.
    const target = m[3].slice(m[3].lastIndexOf(':') + 1);
    const id = /^(pq1[0-9a-f]+|g1[0-9a-z]+)$/.test(target) ? target : m[2];
    rows.push({ height: Number(m[1]), id, key: m[4], text });
  }
  return rows;
}
