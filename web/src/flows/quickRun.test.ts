import { describe, expect, it } from 'vitest';
import { advance, runNote, startRun, type QuickView } from './quickRun';

const view = (v: Partial<QuickView> = {}): QuickView => ({
  id: 'A',
  generating: false,
  statusKnown: true,
  statusFailed: false,
  registered: false,
  regStep: 'idle',
  regFor: null,
  postStep: 'idle',
  postFor: null,
  ...v,
});

describe('the quick run (generate, register, post)', () => {
  it('starts at the step the key is at', () => {
    expect(startRun(view({ id: null }))).toEqual({ stage: 'key', id: null, fired: false });
    expect(startRun(view())).toEqual({ stage: 'register', id: 'A', fired: false });
    expect(startRun(view({ registered: true }))).toEqual({ stage: 'post', id: 'A', fired: false });
    // A Register already in flight for this key is adopted, not started a second time.
    expect(startRun(view({ regStep: 'sign', regFor: 'A' }))).toEqual({
      stage: 'register',
      id: 'A',
      fired: true,
    });
    // One for another key is not this run's.
    expect(startRun(view({ regStep: 'sign', regFor: 'Z' }))).toEqual({
      stage: 'register',
      id: 'A',
      fired: false,
    });
  });

  it("does not adopt the previous key's Register still in flight: waits for it, then registers its own", () => {
    // A run on key A is registering it; the visitor asks for a new key (the run stops) ...
    const onA = { stage: 'register' as const, id: 'A', fired: true };
    const stop = advance(onA, view({ id: 'A', generating: true, regStep: 'relay', regFor: 'A' }));
    expect(stop.run).toBeNull();
    // ... and runs again on key B while A's Register is still being relayed.
    const busyA = view({ id: 'B', regStep: 'relay', regFor: 'A' });
    let a = advance(startRun(busyA), busyA);
    expect(a).toEqual({ run: { stage: 'register', id: 'B', fired: false } });
    expect(runNote(a.run!, busyA)).toMatch(/waiting for the Register .*another key/);
    // A's Register ends (its result marks nothing: A is not the current key); B's own is started.
    a = advance(a.run!, view({ id: 'B', regStep: 'done', regFor: 'A' }));
    expect(a).toEqual({ run: { stage: 'register', id: 'B', fired: true }, act: 'register' });
    a = advance(a.run!, view({ id: 'B', regStep: 'sign', regFor: 'B' }));
    expect(a.act).toBeUndefined();
    a = advance(a.run!, view({ id: 'B', regStep: 'done', regFor: 'B', registered: true }));
    expect(a).toEqual({ run: { stage: 'post', id: 'B', fired: true }, act: 'post' });
    // A failed Register for A does not stop B's run either.
    const b = advance(
      startRun(view({ id: 'B', regStep: 'sign', regFor: 'A' })),
      view({ id: 'B', regStep: 'error', regFor: 'A' }),
    );
    expect(b.act).toBe('register');
  });

  it('adopts a Register for its own key started by hand while it waited', () => {
    const run = { stage: 'register' as const, id: 'B', fired: false };
    expect(advance(run, view({ id: 'B', regStep: 'pow', regFor: 'B' }))).toEqual({
      run: { stage: 'register', id: 'B', fired: true },
    });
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
    expect(runNote(run, view({ statusKnown: false }))).toMatch(/waiting for the registry/);
    expect(runNote(run, view({ statusKnown: false }))).not.toMatch(/registering/);
    expect(advance(run, view({ statusKnown: true, registered: true })).act).toBe('post');
  });

  it('stops, sending nothing, when the registry could not be read', () => {
    const run = startRun(view({ statusKnown: false, statusFailed: true }));
    const a = advance(run, view({ statusKnown: false, statusFailed: true }));
    expect(a.run).toBeNull();
    expect(a.act).toBeUndefined();
    expect(a.stopped).toMatch(/could not read the registry/);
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

  it('adopts a post in flight for its own key (one post, not a second into the cooldown)', () => {
    const busy = view({ registered: true, postStep: 'relay', postFor: 'A' });
    let a = advance(startRun(busy), busy);
    expect(a).toEqual({ run: { stage: 'post', id: 'A', fired: true } });
    a = advance(a.run!, view({ registered: true, postStep: 'done', postFor: 'A' }));
    expect(a).toEqual({ run: null });
  });

  it('waits for a post in flight for the previous key, then posts its own', () => {
    const busy = view({ registered: true, postStep: 'relay', postFor: 'Z' });
    const run = startRun(busy);
    expect(advance(run, busy)).toEqual({ run });
    expect(runNote(run, busy)).toMatch(/waiting for the post .*another key/);
    expect(advance(run, view({ registered: true, postStep: 'error', postFor: 'Z' })).act).toBe('post');
  });
});
