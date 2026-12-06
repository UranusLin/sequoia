import { describe, expect, it } from 'vitest';
import { parseBoard } from './render';

describe('parseBoard', () => {
  it('reads rows of the pqboard table, unescaping cells', () => {
    const md = [
      '# pqboard',
      '| height | author | key ID | text |',
      '|---|---|---|---|',
      '| 35 | [pq1abc](/r/slhgno/pqid:pq1abc) | `0011223344556677` | a \\| b &lt;i&gt; |',
    ].join('\n');
    expect(parseBoard(md)).toEqual([
      { height: 35, id: 'pq1abc', key: '0011223344556677', text: 'a | b <i>' },
    ]);
  });
});
