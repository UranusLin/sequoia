// Reads the post table out of pqboard's Render output (markdown).
export type BoardRow = { height: number; id: string; key: string; text: string };

export function parseBoard(md: string): BoardRow[] {
  const rows: BoardRow[] = [];
  for (const line of md.split('\n')) {
    const m = /^\|\s*(\d+)\s*\|\s*\[([^\]]+)\]\([^)]*\)\s*\|\s*`([^`]*)`\s*\|\s?(.*?)\s?\|\s*$/.exec(line);
    if (!m) continue;
    const text = m[4]
      .replace(/\\\|/g, '|')
      .replace(/&lt;/g, '<')
      .replace(/&gt;/g, '>')
      .replace(/&amp;/g, '&')
      .replace(/\\(.)/g, '$1');
    rows.push({ height: Number(m[1]), id: m[2], key: m[3], text });
  }
  return rows;
}
