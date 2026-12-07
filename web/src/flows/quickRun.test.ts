import { describe, expect, it } from 'vitest';
import { advance, startRun, type QuickView } from './quickRun';

const view = (v: Partial<QuickView> = {}): QuickView => ({
  id: 'A',
  generating: false,
  statusKnown: true,
  registered: false,
  regStep: 'idle',
  postStep: 'idle',
  ...v,
});

describe('the quick run (generate, register, post)', () => {
  it('starts at the step the key is at', () => {
    expect(startRun(view({ id: null }))).toEqual({ stage: 'key', id: null, fired: false });
    expect(startRun(view())).toEqual({ stage: 'register', id: 'A', fired: false });
    expect(startRun(view({ registered: true }))).toEqual({ stage: 'post', id: 'A', fired: false });
    // A Register already in flight is adopted, not started a second time.
    expect(startRun(view({ regStep: 'sign' }))).toEqual({ stage: 'register', id: 'A', fired: true });
  });

  it('runs generate, register and post once each, for the key it made', () => {
    let a = advance(startRun(view({ id: null })), view({ id: null, generating: true }));
    expect(a).toEqual({ run: { stage: 'key', id: null, fired: false } });
    a = advance(a.run!, view({ id: 'K' }));
    expect(a).toEqual({ run: { stage: 'register', id: 'K', fired: true }, act: 'register' });
    a = advance(a.run!, view({ id: 'K', regStep: 'sign' }));
    expect(a.act).toBeUndefined();
    // The call has finished but the key is not marked registered yet: wait, do not stop or repeat.
    a = advance(a.run!, view({ id: 'K', regStep: 'done' }));
    expect(a).toEqual({ run: { stage: 'register', id: 'K', fired: true } });
    a = advance(a.run!, view({ id: 'K', regStep: 'done', registered: true }));
    expect(a).toEqual({ run: { stage: 'post', id: 'K', fired: true }, act: 'post' });
    a = advance(a.run!, view({ id: 'K', registered: true, postStep: 'sign' }));
    expect(a.run).not.toBeNull();
    a = advance(a.run!, view({ id: 'K', registered: true, postStep: 'done' }));
    expect(a).toEqual({ run: null });
  });

  it('stops when the key could not be generated', () => {
    expect(advance(startRun(view({ id: null })), view({ id: null, generating: false }))).toEqual({
      run: null,
    });
  });

  it('waits for the registry status of an unlocked or imported key before registering it', () => {
    const run = startRun(view({ statusKnown: false }));
    expect(advance(run, view({ statusKnown: false }))).toEqual({ run });
    expect(advance(run, view({ statusKnown: true, registered: true })).act).toBe('post');
  });

  it('stops, without registering or posting, when the key is forgotten or replaced mid-run', () => {
    const reg = { stage: 'register' as const, id: 'A', fired: true };
    for (const id of [null, 'B']) {
      const a = advance(reg, view({ id, regStep: 'idle' }));
      expect(a.run).toBeNull();
      expect(a.act).toBeUndefined();
      expect(a.stopped).toMatch(/key changed/);
    }
    // Asked for a new key while Register is signing (the keygen waits behind the signature in the worker).
    const c = advance(reg, view({ id: 'A', generating: true, regStep: 'done', registered: true }));
    expect(c.run).toBeNull();
    expect(c.act).toBeUndefined();
    const post = { stage: 'post' as const, id: 'A', fired: false };
    const b = advance(post, view({ id: 'B', registered: true }));
    expect(b.run).toBeNull();
    expect(b.act).toBeUndefined();
  });

  it('stops when Register fails, and never fires it twice', () => {
    const run = { stage: 'register' as const, id: 'A', fired: true };
    expect(advance(run, view({ regStep: 'error' }))).toEqual({ run: null });
    // An earlier failed attempt (before this run) does not stop a new run: it registers.
    expect(advance(startRun(view({ regStep: 'error' })), view({ regStep: 'error' })).act).toBe('register');
  });

  it('waits for a post already in flight, then posts', () => {
    const run = startRun(view({ registered: true }));
    expect(advance(run, view({ registered: true, postStep: 'relay' }))).toEqual({ run });
    expect(advance(run, view({ registered: true, postStep: 'error' })).act).toBe('post');
  });
});
