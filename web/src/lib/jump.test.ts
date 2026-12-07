import { describe, expect, it } from 'vitest';
import { isPlainClick } from './jump';

const click = (e: Partial<Parameters<typeof isPlainClick>[0]> = {}) => ({
  button: 0,
  metaKey: false,
  ctrlKey: false,
  shiftKey: false,
  altKey: false,
  defaultPrevented: false,
  ...e,
});

describe('jump links', () => {
  it('handle only a plain primary click; the browser keeps new-tab, new-window and download clicks', () => {
    expect(isPlainClick(click())).toBe(true);
    for (const k of ['metaKey', 'ctrlKey', 'shiftKey', 'altKey'] as const)
      expect(isPlainClick(click({ [k]: true }))).toBe(false);
    expect(isPlainClick(click({ button: 1 }))).toBe(false);
    expect(isPlainClick(click({ defaultPrevented: true }))).toBe(false);
  });
});
