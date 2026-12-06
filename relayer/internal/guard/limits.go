package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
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

// Budget caps the gas and the ugnot spent per UTC day, in total and per
// class (for example "register", so registrations cannot use up the budget
// that posts and attestations need). A call reserves its gas cap and its
// worst-case ugnot before it is queued, and settles to the real figures once
// it has run, so queued calls cannot overshoot the budget together. With a
// state file (Persist), the day's counters survive a restart.
type Budget struct {
	mu      sync.Mutex
	now     Clock
	day     string
	total   counter
	classes map[string]*counter
	file    string
	saveErr func(error)
}

// counter is one budget: limits (0: none), spent and reserved.
type counter struct {
	GasLimit   int64 `json:"-"`
	UgnotLimit int64 `json:"-"`
	GasUsed    int64 `json:"gasUsed"`
	UgnotUsed  int64 `json:"ugnotUsed"`
	gasHeld    int64
	ugnotHeld  int64
}

func (c *counter) fits(gas, ugnot int64) bool {
	return (c.GasLimit <= 0 || c.GasUsed+c.gasHeld+gas <= c.GasLimit) &&
		(c.UgnotLimit <= 0 || c.UgnotUsed+c.ugnotHeld+ugnot <= c.UgnotLimit)
}

func NewBudget(now Clock, gasPerDay, ugnotPerDay int64) *Budget {
	return &Budget{now: now, total: counter{GasLimit: gasPerDay, UgnotLimit: ugnotPerDay}, classes: map[string]*counter{}}
}

// SetClassLimit gives class its own daily limits, inside the total.
func (b *Budget) SetClassLimit(class string, gasPerDay, ugnotPerDay int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.class(class)
	c.GasLimit, c.UgnotLimit = gasPerDay, ugnotPerDay
}

func (b *Budget) class(name string) *counter {
	c, ok := b.classes[name]
	if !ok {
		c = &counter{}
		b.classes[name] = c
	}
	return c
}

func (b *Budget) roll() {
	if d := b.now().UTC().Format(time.DateOnly); d != b.day {
		b.day = d
		b.total.GasUsed, b.total.UgnotUsed = 0, 0
		for _, c := range b.classes {
			c.GasUsed, c.UgnotUsed = 0, 0
		}
	}
}

// Reserve holds gas and ugnot for one call of class ("" for none), or
// returns the time until the budget resets.
func (b *Budget) Reserve(class string, gas, ugnot int64) (bool, time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roll()
	c := b.classes[class]
	if !b.total.fits(gas, ugnot) || (c != nil && !c.fits(gas, ugnot)) {
		t := b.now().UTC()
		return false, t.Truncate(24 * time.Hour).Add(24 * time.Hour).Sub(t)
	}
	b.total.gasHeld += gas
	b.total.ugnotHeld += ugnot
	if c != nil {
		c.gasHeld += gas
		c.ugnotHeld += ugnot
	}
	b.save()
	return true, 0
}

// Settle releases a reservation and records what was actually spent.
func (b *Budget) Settle(class string, heldGas, heldUgnot, gasUsed, ugnotSpent int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range []*counter{&b.total, b.classes[class]} {
		if c == nil {
			continue
		}
		c.gasHeld -= heldGas
		c.ugnotHeld -= heldUgnot
	}
	b.roll()
	for _, c := range []*counter{&b.total, b.classes[class]} {
		if c == nil {
			continue
		}
		c.GasUsed += gasUsed
		c.UgnotUsed += ugnotSpent
	}
	b.save()
}

// budgetFile is the persisted state: the day's spend, with reservations
// still open counted as spent (after a crash their outcome is unknown).
type budgetFile struct {
	Day     string             `json:"day"`
	Total   counter            `json:"total"`
	Classes map[string]counter `json:"classes"`
}

// Persist loads today's counters from path, if it holds today's, and saves
// them there after every change (write to a temporary file, then rename).
// onErr is told about failed saves; the budget keeps working in memory.
func (b *Budget) Persist(path string, onErr func(error)) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.file, b.saveErr = path, onErr
	b.roll()
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return b.writeFile()
	case err != nil:
		return err
	}
	var f budgetFile
	if err := json.Unmarshal(data, &f); err != nil {
		return fmt.Errorf("budget state %s: %v", path, err)
	}
	if f.Day == b.day {
		b.total.GasUsed, b.total.UgnotUsed = f.Total.GasUsed, f.Total.UgnotUsed
		for name, c := range f.Classes {
			k := b.class(name)
			k.GasUsed, k.UgnotUsed = c.GasUsed, c.UgnotUsed
		}
	}
	return b.writeFile()
}

func (b *Budget) save() {
	if b.file == "" {
		return
	}
	if err := b.writeFile(); err != nil && b.saveErr != nil {
		b.saveErr(err)
	}
}

func (b *Budget) writeFile() error {
	f := budgetFile{Day: b.day, Total: b.total, Classes: map[string]counter{}}
	f.Total.GasUsed += b.total.gasHeld
	f.Total.UgnotUsed += b.total.ugnotHeld
	for name, c := range b.classes {
		k := *c
		k.GasUsed += c.gasHeld
		k.UgnotUsed += c.ugnotHeld
		f.Classes[name] = k
	}
	data, _ := json.Marshal(f)
	return WriteFileAtomic(b.file, data)
}

// WriteFileAtomic writes data to a temporary file next to path, syncs it,
// and renames it over path.
func WriteFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// BudgetStatus is the public view of the budget.
type BudgetStatus struct {
	Day            string                  `json:"day,omitempty"`
	GasLimit       int64                   `json:"gasLimit"`
	GasUsed        int64                   `json:"gasUsed"`
	GasRemaining   int64                   `json:"gasRemaining"`
	UgnotLimit     int64                   `json:"ugnotLimit"`
	UgnotSpent     int64                   `json:"ugnotSpent"`
	UgnotRemaining int64                   `json:"ugnotRemaining"`
	Classes        map[string]BudgetStatus `json:"classes,omitempty"`
}

func status(day string, c *counter) BudgetStatus {
	s := BudgetStatus{Day: day, GasLimit: c.GasLimit, GasUsed: c.GasUsed, UgnotLimit: c.UgnotLimit, UgnotSpent: c.UgnotUsed}
	if c.GasLimit > 0 {
		s.GasRemaining = max(0, c.GasLimit-c.GasUsed-c.gasHeld)
	}
	if c.UgnotLimit > 0 {
		s.UgnotRemaining = max(0, c.UgnotLimit-c.UgnotUsed-c.ugnotHeld)
	}
	return s
}

func (b *Budget) Status() BudgetStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roll()
	s := status(b.day, &b.total)
	for name, c := range b.classes {
		if s.Classes == nil {
			s.Classes = map[string]BudgetStatus{}
		}
		cs := status("", c)
		s.Classes[name] = cs
	}
	return s
}
