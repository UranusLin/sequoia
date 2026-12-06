import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { authorizeSignature, realmSnippet } from './snippet';

const readme = readFileSync(join(import.meta.dirname, '..', '..', '..', 'README.md'), 'utf8');

describe('snippet', () => {
  it('is the README snippet, verbatim', () => expect(readme).toContain(realmSnippet));
  it('quotes the real Authorize signature', () => expect(readme).toContain(authorizeSignature));
});
