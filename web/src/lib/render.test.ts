import { describe, expect, it } from 'vitest';
import { parseBoard } from './render';

describe('parseBoard', () => {
  it('reads rows of the pqboard table, unescaping cells', () => {
    const md = [
      '# pqboard',
      '| height | author | key ID | text |',
      '|---|---|---|---|',
      '| 35 | [pq1abcdef0...cdef](/r/slhgno/pqid:pq1abcdef0123cdef) | `0011223344556677` | a \\| b &lt;i&gt; |',
    ].join('\n');
    expect(parseBoard(md)).toEqual([
      { height: 35, id: 'pq1abcdef0123cdef', key: '0011223344556677', text: 'a | b <i>' },
    ]);
  });
});
