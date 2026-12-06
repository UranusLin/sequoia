package guard

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPoW(t *testing.T) {
	c := newClock()
	p, err := NewPoW(c.now, 8, 2*time.Minute, 4)
	if err != nil {
		t.Fatal(err)
	}
	tok, exp := p.Issue(ActionRegister, "pk-A")
	if exp.Sub(c.now()) != 2*time.Minute {
		t.Fatalf("expiry %v", exp)
	}
	n := Solve(tok, 8)
	refused := func(name string, err error, want string) {
		t.Helper()
		if err == nil || !errors.Is(err, ErrPoW) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A nonce that does not solve it (the first that fails).
	bad := uint64(0)
	for Solves(tok, bad, 8) {
		bad++
	}
	refused("wrong nonce", p.Verify(ActionRegister, "pk-A", tok, bad), "does not solve")
	refused("other subject", p.Verify(ActionRegister, "pk-B", tok, n), "another subject")
	refused("other action", p.Verify(ActionFund, "pk-A", tok, n), "another action")
	forged := append([]byte{}, tok...)
	forged[2] = 1 // lower the difficulty: the MAC no longer matches
	refused("forged", p.Verify(ActionRegister, "pk-A", forged, Solve(forged, 1)), "not issued here")
	refused("short", p.Verify(ActionRegister, "pk-A", tok[:10], n), "malformed")
	other, _ := NewPoW(c.now, 8, time.Minute, 4)
	refused("other process", other.Verify(ActionRegister, "pk-A", tok, n), "not issued here")

	if err := p.Verify(ActionRegister, "pk-A", tok, n); err != nil {
		t.Fatal(err)
	}
	refused("replay", p.Verify(ActionRegister, "pk-A", tok, n), "already used")

	tok2, _ := p.Issue(ActionRegister, "pk-A")
	c.add(2*time.Minute + time.Second)
	refused("expired", p.Verify(ActionRegister, "pk-A", tok2, Solve(tok2, 8)), "expired")

	// A challenge issued before the difficulty was raised is refused.
	low, _ := NewPoW(c.now, 4, time.Minute, 4)
	low.key = p.key
	tok3, _ := low.Issue(ActionRegister, "pk-A")
	refused("easier challenge", p.Verify(ActionRegister, "pk-A", tok3, Solve(tok3, 4)), "below the current")

	// The replay set is bounded: when full of live entries, refuse.
	q, _ := NewPoW(c.now, 1, time.Minute, 2)
	for i := 0; i < 2; i++ {
		tk, _ := q.Issue(ActionFund, "id")
		if err := q.Verify(ActionFund, "id", tk, Solve(tk, 1)); err != nil {
			t.Fatal(err)
		}
	}
	tk, _ := q.Issue(ActionFund, "id")
	refused("full", q.Verify(ActionFund, "id", tk, Solve(tk, 1)), "too many")
	c.add(2 * time.Minute) // the two used entries expire and are swept
	tk, _ = q.Issue(ActionFund, "id")
	if err := q.Verify(ActionFund, "id", tk, Solve(tk, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPoW(c.now, 0, time.Minute, 1); err == nil {
		t.Fatal("difficulty 0 accepted")
	}
}

// TestSolveFixed pins the first nonce for a fixed token, the same value the
// website's solver (web/src/lib/pow.test.ts) must find.
func TestSolveFixed(t *testing.T) {
	if n := Solve([]byte("challenge-token"), 12); n != 12812 {
		t.Fatalf("got %d", n)
	}
}

// TestPoWCheckConsumeRelease: Check does not spend a token, Consume does,
// and Release gives it back exactly once.
func TestPoWCheckConsumeRelease(t *testing.T) {
	c := newClock()
	p, err := NewPoW(c.now, 4, time.Minute, 10)
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := p.Issue(ActionRegister, "pk")
	n := Solve(tok, 4)
	for range 3 {
		if err := p.Check(ActionRegister, "pk", tok, n); err != nil {
			t.Fatalf("check must not spend: %v", err)
		}
	}
	if err := p.Consume(tok); err != nil {
		t.Fatal(err)
	}
	if err := p.Check(ActionRegister, "pk", tok, n); err == nil {
		t.Fatal("a consumed token passed Check")
	}
	if err := p.Consume(tok); err == nil {
		t.Fatal("a consumed token was consumed again")
	}
	p.Release(tok)
	p.Release(tok) // the second release does nothing
	if err := p.Verify(ActionRegister, "pk", tok, n); err != nil {
		t.Fatalf("after one release the token passes once more: %v", err)
	}
	p.Release(tok)
	if err := p.Verify(ActionRegister, "pk", tok, n); err == nil {
		t.Fatal("a token was refunded twice")
	}
	if _, err := NewPoW(c.now, MaxDifficulty+1, time.Minute, 10); err == nil || MaxDifficulty != 40 {
		t.Fatal("difficulty above MaxDifficulty (40) must be refused")
	}
}
