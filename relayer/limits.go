package main

import (
	"math"
	"sync"
	"time"
)

// Clock is the time source of the limiter and the budget, so tests can move
// time by hand.
type Clock func() time.Time

// bucket is a token bucket: Burst tokens, refilled at Rate per second.
type bucket struct {
	tokens float64
	last   time.Time
}

// RateLimiter is a token-bucket limiter keyed by client (per-IP) plus one
// global bucket.
type RateLimiter struct {
	mu                     sync.Mutex
	now                    Clock
	perKeyRate, globalRate float64 // tokens per second
	perKeyBurst            float64
	globalBurst            float64
	keys                   map[string]*bucket
	global                 bucket
	lastSweep              time.Time
}

// NewRateLimiter takes rates per minute.
func NewRateLimiter(now Clock, perKeyPerMin float64, perKeyBurst int, globalPerMin float64, globalBurst int) *RateLimiter {
	t := now()
	return &RateLimiter{
		now: now, perKeyRate: perKeyPerMin / 60, globalRate: globalPerMin / 60,
		perKeyBurst: float64(perKeyBurst), globalBurst: float64(globalBurst),
		keys:   map[string]*bucket{},
		global: bucket{tokens: float64(globalBurst), last: t}, lastSweep: t,
	}
}

// Allow takes one token from key's bucket and one from the global bucket.
// If either is empty it takes nothing and returns how long to wait.
func (l *RateLimiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.now()
	l.sweep(t)
	b, ok := l.keys[key]
	if !ok {
		b = &bucket{tokens: l.perKeyBurst, last: t}
		l.keys[key] = b
	}
	refill(b, t, l.perKeyRate, l.perKeyBurst)
	refill(&l.global, t, l.globalRate, l.globalBurst)
	if b.tokens < 1 {
		return false, wait(b, l.perKeyRate)
	}
	if l.global.tokens < 1 {
		return false, wait(&l.global, l.globalRate)
	}
	b.tokens--
	l.global.tokens--
	return true, 0
}

func refill(b *bucket, t time.Time, rate, burst float64) {
	if el := t.Sub(b.last).Seconds(); el > 0 {
		b.tokens = math.Min(burst, b.tokens+el*rate)
	}
	b.last = t
}

func wait(b *bucket, rate float64) time.Duration {
	if rate <= 0 {
		return time.Hour
	}
	return time.Duration((1 - b.tokens) / rate * float64(time.Second))
}

// sweep forgets clients whose bucket is full again, at most once a minute,
// so the map does not grow with every address ever seen.
func (l *RateLimiter) sweep(t time.Time) {
	if t.Sub(l.lastSweep) < time.Minute {
		return
	}
	l.lastSweep = t
	for k, b := range l.keys {
		refill(b, t, l.perKeyRate, l.perKeyBurst)
		if b.tokens >= l.perKeyBurst {
			delete(l.keys, k)
		}
	}
}

// Budget caps the gas and the ugnot the relayer spends per UTC day. A call
// reserves its gas cap and its worst-case ugnot before it is queued, and
// settles to the real figures once it has run, so queued calls cannot
// overshoot the budget together.
type Budget struct {
	mu                   sync.Mutex
	now                  Clock
	day                  string
	gasLimit, ugnotLimit int64 // 0: no limit
	gasUsed, ugnotUsed   int64 // settled
	gasHeld, ugnotHeld   int64 // reserved by queued or running calls
}

func NewBudget(now Clock, gasPerDay, ugnotPerDay int64) *Budget {
	return &Budget{now: now, gasLimit: gasPerDay, ugnotLimit: ugnotPerDay}
}

func (b *Budget) roll() {
	if d := b.now().UTC().Format(time.DateOnly); d != b.day {
		b.day, b.gasUsed, b.ugnotUsed = d, 0, 0
	}
}

// Reserve holds gas and ugnot for one call, or returns the time until the
// budget resets.
func (b *Budget) Reserve(gas, ugnot int64) (bool, time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roll()
	if (b.gasLimit > 0 && b.gasUsed+b.gasHeld+gas > b.gasLimit) ||
		(b.ugnotLimit > 0 && b.ugnotUsed+b.ugnotHeld+ugnot > b.ugnotLimit) {
		t := b.now().UTC()
		return false, t.Truncate(24 * time.Hour).Add(24 * time.Hour).Sub(t)
	}
	b.gasHeld += gas
	b.ugnotHeld += ugnot
	return true, 0
}

// Settle releases a reservation and records what was actually spent.
func (b *Budget) Settle(heldGas, heldUgnot, gasUsed, ugnotSpent int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.gasHeld -= heldGas
	b.ugnotHeld -= heldUgnot
	b.roll()
	b.gasUsed += gasUsed
	b.ugnotUsed += ugnotSpent
}

// BudgetStatus is the public view of the budget.
type BudgetStatus struct {
	Day            string `json:"day"`
	GasLimit       int64  `json:"gasLimit"`
	GasUsed        int64  `json:"gasUsed"`
	GasRemaining   int64  `json:"gasRemaining"`
	UgnotLimit     int64  `json:"ugnotLimit"`
	UgnotSpent     int64  `json:"ugnotSpent"`
	UgnotRemaining int64  `json:"ugnotRemaining"`
}

func (b *Budget) Status() BudgetStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roll()
	s := BudgetStatus{Day: b.day, GasLimit: b.gasLimit, GasUsed: b.gasUsed, UgnotLimit: b.ugnotLimit, UgnotSpent: b.ugnotUsed}
	if b.gasLimit > 0 {
		s.GasRemaining = max(0, b.gasLimit-b.gasUsed-b.gasHeld)
	}
	if b.ugnotLimit > 0 {
		s.UgnotRemaining = max(0, b.ugnotLimit-b.ugnotUsed-b.ugnotHeld)
	}
	return s
}
