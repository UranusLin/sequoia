package guard

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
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
	if ok, _ := b.Reserve("", 80, 100); !ok {
		t.Fatal("first reserve")
	}
	if ok, _ := b.Reserve("", 80, 100); !ok {
		t.Fatal("second reserve")
	}
	// 160 held: a third 80 would exceed 200 even though nothing is spent yet.
	ok, wait := b.Reserve("", 80, 100)
	if ok || wait != 14*time.Hour {
		t.Fatalf("third: ok=%v wait=%v, want refused until midnight UTC (14h)", ok, wait)
	}
	b.Settle("", 80, 100, 50, 60) // the call used less than its cap
	b.Settle("", 80, 100, 0, 0)   // refused after simulation: nothing spent
	if s := b.Status(); s.GasUsed != 50 || s.GasRemaining != 150 || s.UgnotSpent != 60 || s.UgnotRemaining != 940 {
		t.Fatalf("status %+v", s)
	}
	if ok, _ := b.Reserve("", 150, 10); !ok {
		t.Fatal("exactly the remaining gas must fit")
	}
	b.Settle("", 150, 10, 150, 10)
	if ok, _ := b.Reserve("", 1, 1); ok {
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
	if ok, _ := b.Reserve("", 1e12, 100); !ok {
		t.Fatal("gas limit 0 means none")
	}
	if ok, _ := b.Reserve("", 1, 100); ok {
		t.Fatal("ugnot limit must hold")
	}
}

// TestRegisterSubBudget: registrations have their own daily limit inside
// the total, so free registrations cannot use up what posts need.
func TestRegisterSubBudget(t *testing.T) {
	c := newClock()
	b := NewBudget(c.now, 1000, 0)
	b.SetClassLimit("register", 300, 0)
	for i := 0; i < 3; i++ {
		if ok, _ := b.Reserve("register", 100, 0); !ok {
			t.Fatalf("register %d refused", i)
		}
		b.Settle("register", 100, 0, 100, 0)
	}
	if ok, _ := b.Reserve("register", 100, 0); ok {
		t.Fatal("a fourth registration passed the register budget")
	}
	if ok, _ := b.Reserve("", 700, 0); !ok {
		t.Fatal("posts must still have the rest of the total")
	}
	s := b.Status()
	if s.Classes["register"].GasUsed != 300 || s.Classes["register"].GasRemaining != 0 || s.GasRemaining != 0 {
		t.Fatalf("status %+v", s)
	}
}

// TestBudgetPersist: the day's spend survives a restart, open reservations
// count as spent after a crash, and another day starts from zero.
func TestBudgetPersist(t *testing.T) {
	c := newClock()
	path := filepath.Join(t.TempDir(), "budget.json")
	b := NewBudget(c.now, 1000, 500)
	b.SetClassLimit("register", 400, 0)
	if err := b.Persist(path, nil); err != nil {
		t.Fatal(err)
	}
	b.Reserve("register", 100, 50)
	b.Settle("register", 100, 50, 80, 40)
	b.Reserve("", 200, 10) // still open when the process dies

	b2 := NewBudget(c.now, 1000, 500)
	b2.SetClassLimit("register", 400, 0)
	if err := b2.Persist(path, nil); err != nil {
		t.Fatal(err)
	}
	s := b2.Status()
	if s.GasUsed != 280 || s.UgnotSpent != 50 || s.Classes["register"].GasUsed != 80 {
		t.Fatalf("after restart: %+v", s)
	}
	c.add(24 * time.Hour)
	b3 := NewBudget(c.now, 1000, 500)
	if err := b3.Persist(path, nil); err != nil {
		t.Fatal(err)
	}
	if s := b3.Status(); s.GasUsed != 0 {
		t.Fatalf("next day: %+v", s)
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := NewBudget(c.now, 1, 1).Persist(path, nil); err == nil {
		t.Fatal("a corrupt state file must stop the start")
	}
}

// TestRateLimitTableIsBounded: two million distinct keys (a client rotating
// source addresses) leave at most the configured number of entries, the
// least recently used ones are the ones forgotten, and a key that is in use
// keeps its bucket.
func TestRateLimitTableIsBounded(t *testing.T) {
	c := newClock()
	l := NewRateLimiter(c.now, 6, 3, 1e12, 1<<40).SetMaxKeys(1000)
	allowN(l, "victim", 3) // empty bucket
	for i := range 2_000_000 {
		l.AllowKey(ClientKey(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255)))
		if i%500 == 0 {
			l.AllowKey("victim") // stays recently used
		}
	}
	n, evicted := l.Tracked()
	if n > 1000 || len(l.keys) != n {
		t.Fatalf("%d entries (map %d), cap 1000", n, len(l.keys))
	}
	if evicted < 1_000_000 {
		t.Fatalf("only %d evictions", evicted)
	}
	if ok, _ := l.AllowKey("victim"); ok {
		t.Fatal("a key in use was evicted and got a fresh burst")
	}
}

// TestRateLimitMemoryAtDefaultCap: two million distinct IPv6 sources, the
// review's figure, held at the default cap.
func TestRateLimitMemoryAtDefaultCap(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	l := NewRateLimiter(newClock().now, 6, 3, 1e12, 1<<40)
	for i := range 2_000_000 {
		l.AllowKey(ClientKey(fmt.Sprintf("2001:db8:%x:%x::1", i>>16, i&0xffff)))
	}
	runtime.GC()
	runtime.ReadMemStats(&m1)
	n, _ := l.Tracked()
	heap := int64(m1.HeapAlloc) - int64(m0.HeapAlloc)
	t.Logf("2,000,000 distinct /64s: %d tracked, heap %.1f MB", n, float64(heap)/1e6)
	if n != DefaultMaxKeys || heap > 40e6 {
		t.Fatalf("%d tracked, heap %d bytes", n, heap)
	}
	runtime.KeepAlive(l)
}

func TestRateLimitDefaultCap(t *testing.T) {
	l := NewRateLimiter(newClock().now, 6, 3, 60, 10)
	for i := range DefaultMaxKeys + 500 {
		l.AllowKey(fmt.Sprint(i))
	}
	if n, _ := l.Tracked(); n != DefaultMaxKeys {
		t.Fatalf("%d tracked, want the default cap %d", n, DefaultMaxKeys)
	}
}

// TestRefusedKeyDoesNotSpendGlobal: AllowKey refusals never touch the
// global bucket; Allow refunds the client's token when the global bucket
// refuses.
func TestRefusedKeyDoesNotSpendGlobal(t *testing.T) {
	c := newClock()
	l := NewRateLimiter(c.now, 1, 2, 1, 4) // noisy takes its burst of 2, leaving 2
	for range 100 {
		l.Allow("noisy")
	}
	for i, k := range []string{"x", "y"} {
		if ok, _ := l.Allow(k); !ok {
			t.Fatalf("client %d refused: the noisy client drained the global bucket", i)
		}
	}
}
