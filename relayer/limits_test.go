package main

import (
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time      { return c.t }
func (c *fakeClock) add(d time.Duration) { c.t = c.t.Add(d) }
func newClock() *fakeClock               { return &fakeClock{t: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)} }
func allowN(l *RateLimiter, k string, n int) int {
	ok := 0
	for range n {
		if a, _ := l.Allow(k); a {
			ok++
		}
	}
	return ok
}

func TestRateLimitPerIP(t *testing.T) {
	c := newClock()
	l := NewRateLimiter(c.now, 6, 3, 1000, 1000) // 1 per 10 s, burst 3
	if got := allowN(l, "a", 5); got != 3 {
		t.Fatalf("burst: %d allowed, want 3", got)
	}
	ok, wait := l.Allow("a")
	if ok || wait <= 0 || wait > 10*time.Second {
		t.Fatalf("4th: ok=%v wait=%v, want refused with a wait of at most 10s", ok, wait)
	}
	if got := allowN(l, "b", 3); got != 3 {
		t.Fatalf("another IP has its own bucket: %d", got)
	}
	c.add(10 * time.Second)
	if got := allowN(l, "a", 2); got != 1 {
		t.Fatalf("after 10 s: %d allowed, want 1", got)
	}
}

func TestRateLimitGlobal(t *testing.T) {
	c := newClock()
	l := NewRateLimiter(c.now, 60, 5, 60, 4) // global burst 4
	total := 0
	for _, ip := range []string{"a", "b", "c"} {
		total += allowN(l, ip, 2)
	}
	if total != 4 {
		t.Fatalf("global burst: %d allowed, want 4", total)
	}
	// A refusal by the global bucket must not eat the client's own token.
	c.add(time.Second)
	if ok, _ := l.Allow("c"); !ok {
		t.Fatal("after one global token refilled, c must pass")
	}
}

func TestRateLimitSweep(t *testing.T) {
	c := newClock()
	l := NewRateLimiter(c.now, 60, 2, 1000, 1000)
	for _, ip := range []string{"a", "b", "c"} {
		l.Allow(ip)
	}
	c.add(2 * time.Minute)
	l.Allow("d")
	if len(l.keys) != 1 {
		t.Fatalf("idle clients kept: %d entries", len(l.keys))
	}
}

func TestBudget(t *testing.T) {
	c := newClock()
	b := NewBudget(c.now, 200, 1000)
	if ok, _ := b.Reserve(80, 100); !ok {
		t.Fatal("first reserve")
	}
	if ok, _ := b.Reserve(80, 100); !ok {
		t.Fatal("second reserve")
	}
	// 160 held: a third 80 would exceed 200 even though nothing is spent yet.
	ok, wait := b.Reserve(80, 100)
	if ok || wait != 14*time.Hour {
		t.Fatalf("third: ok=%v wait=%v, want refused until midnight UTC (14h)", ok, wait)
	}
	b.Settle(80, 100, 50, 60) // the call used less than its cap
	b.Settle(80, 100, 0, 0)   // refused after simulation: nothing spent
	if s := b.Status(); s.GasUsed != 50 || s.GasRemaining != 150 || s.UgnotSpent != 60 || s.UgnotRemaining != 940 {
		t.Fatalf("status %+v", s)
	}
	if ok, _ := b.Reserve(150, 10); !ok {
		t.Fatal("exactly the remaining gas must fit")
	}
	b.Settle(150, 10, 150, 10)
	if ok, _ := b.Reserve(1, 1); ok {
		t.Fatal("budget spent")
	}
	c.add(14 * time.Hour) // next UTC day
	if s := b.Status(); s.GasUsed != 0 || s.GasRemaining != 200 || s.Day != "2026-12-08" {
		t.Fatalf("after midnight: %+v", s)
	}
}

func TestBudgetUgnot(t *testing.T) {
	c := newClock()
	b := NewBudget(c.now, 0, 150) // no gas limit
	if ok, _ := b.Reserve(1e12, 100); !ok {
		t.Fatal("gas limit 0 means none")
	}
	if ok, _ := b.Reserve(1, 100); ok {
		t.Fatal("ugnot limit must hold")
	}
}
