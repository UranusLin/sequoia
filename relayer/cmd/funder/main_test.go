package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"sequoia/relayer/internal/gnochain"
	"sequoia/relayer/internal/guard"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

// fakeChain: every pq1 ID is active unless listed inactive; Submit returns
// the next scripted outcome and records what the state file held then.
type fakeChain struct {
	mu        sync.Mutex
	inactive  map[string]bool
	results   []gnochain.Result
	errs      []error
	calls     []gnochain.Call
	statePath string
	seen      []string // the state file's status of the ID at each Submit
}

func (f *fakeChain) Address() string         { return "g1funder" }
func (f *fakeChain) Balance() (int64, error) { return 9e9, nil }
func (f *fakeChain) Height() (int64, error)  { return 5, nil }
func (f *fakeChain) QEval(pkg, expr string) (string, error) {
	id, _ := strconv.Unquote(strings.TrimSuffix(strings.TrimPrefix(expr, "Status("), ")"))
	if f.inactive[id] {
		return `("none" string)`, nil
	}
	return `("active" string)`, nil
}

func (f *fakeChain) Submit(_ context.Context, c gnochain.Call, _ bool) (gnochain.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, c)
	var st ledgerState
	data, _ := os.ReadFile(f.statePath)
	_ = json.Unmarshal(data, &st)
	f.seen = append(f.seen, st.Funded[c.Args[0]].Status)
	i := len(f.calls) - 1
	if i < len(f.errs) && f.errs[i] != nil {
		return gnochain.Result{}, f.errs[i]
	}
	if i < len(f.results) && f.results[i].TxHash != "-" {
		return f.results[i], nil
	}
	return gnochain.Result{TxHash: "aGFzaA==", Height: 9, GasUsed: 6_500_000, Broadcast: true}, nil
}

func id(n int) string { return "pq1" + strings.Repeat("0", 62) + strconv.Itoa(10+n) }

type env struct {
	t     *testing.T
	clk   *clock
	chain *fakeChain
	path  string
	cfg   Config
	h     http.Handler
}

func newEnv(t *testing.T, path string, chain *fakeChain, clk *clock, mod func(*Config)) *env {
	t.Helper()
	cfg, err := LoadConfig(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	cfg.PoWBits, cfg.IPBurst, cfg.IPPerMin, cfg.GlobalBurst, cfg.GlobalPerMin = 6, 1000, 1000, 1000, 1000
	cfg.MaxTotal, cfg.MaxPerDay, cfg.StateFile = 3, 2, path
	if mod != nil {
		mod(&cfg)
	}
	chain.statePath = path
	l, err := OpenLedger(path, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := guard.NewPoW(clk.now, cfg.PoWBits, cfg.PoWTTL, cfg.PoWMaxOutstanding)
	s := NewServer(cfg, chain, l, guard.NewRateLimiter(clk.now, cfg.IPPerMin, cfg.IPBurst, cfg.GlobalPerMin, cfg.GlobalBurst), p,
		slog.New(slog.NewJSONHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go s.queue.Run(ctx)
	return &env{t: t, clk: clk, chain: chain, path: path, cfg: cfg, h: s.Handler()}
}

func (e *env) do(method, path, body string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "198.51.100.7:4000"
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

// fund solves a challenge for subject and sends it with a request for target.
func (e *env) fund(target, subject string) *httptest.ResponseRecorder {
	e.t.Helper()
	w := e.do("POST", "/v1/challenge", `{"action":"fund","subject":"`+subject+`"}`)
	if w.Code != 200 {
		e.t.Fatalf("challenge: %d %s", w.Code, w.Body)
	}
	var ch struct{ Challenge string }
	_ = json.Unmarshal(w.Body.Bytes(), &ch)
	tok, _ := base64.StdEncoding.DecodeString(ch.Challenge)
	body, _ := json.Marshal(map[string]any{"id": target, "pow": map[string]string{
		"challenge": ch.Challenge, "nonce": strconv.FormatUint(guard.Solve(tok, int(tok[2])), 10)}})
	return e.do("POST", "/v1/fund", string(body))
}

// TestFundOnceEver: one deposit per identity, written to the state file
// before the deposit is broadcast, and still refused after a restart.
func TestFundOnceEver(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	clk := &clock{time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)}
	chain := &fakeChain{}
	e := newEnv(t, path, chain, clk, nil)
	if w := e.fund(id(1), id(1)); w.Code != 200 || !strings.Contains(w.Body.String(), `"amountUgnot":1000000`) {
		t.Fatalf("first: %d %s", w.Code, w.Body)
	}
	if c := chain.calls[0]; c.Func != "Deposit" || c.Args[0] != id(1) || c.Send.AmountOf("ugnot") != 1_000_000 {
		t.Fatalf("call %+v", c)
	}
	if chain.seen[0] != "pending" {
		t.Fatalf("the state file held %q when the deposit was sent; want pending", chain.seen[0])
	}
	if w := e.fund(id(1), id(1)); w.Code != 409 {
		t.Fatalf("second: %d %s", w.Code, w.Body)
	}
	// Restart: a new process with the same state file.
	e2 := newEnv(t, path, chain, clk, nil)
	if w := e2.fund(id(1), id(1)); w.Code != 409 || !strings.Contains(w.Body.String(), `"status":"funded"`) {
		t.Fatalf("after restart: %d %s", w.Code, w.Body)
	}
	if len(chain.calls) != 1 {
		t.Fatalf("%d deposits", len(chain.calls))
	}
}

// TestFundCaps: daily cap (resets at 00:00 UTC, persisted) and total cap.
func TestFundCaps(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	clk := &clock{time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)}
	chain := &fakeChain{}
	e := newEnv(t, path, chain, clk, nil) // total 3, 2 a day
	for i, want := range []int{200, 200, 429} {
		if w := e.fund(id(i), id(i)); w.Code != want {
			t.Fatalf("day 1, %d: %d %s", i, w.Code, w.Body)
		}
	}
	e = newEnv(t, path, chain, clk, nil) // the day's count survives a restart
	if w := e.fund(id(5), id(5)); w.Code != 429 || !strings.Contains(w.Body.String(), "today") {
		t.Fatalf("after restart: %d %s", w.Code, w.Body)
	}
	clk.t = clk.t.Add(24 * time.Hour)
	if w := e.fund(id(2), id(2)); w.Code != 200 {
		t.Fatalf("day 2: %d %s", w.Code, w.Body)
	}
	if w := e.fund(id(3), id(3)); w.Code != 429 || !strings.Contains(w.Body.String(), "total cap") {
		t.Fatalf("total cap: %d %s", w.Code, w.Body)
	}
}

// TestFundRefusals: proof of work, ID shape, inactive identity; a deposit
// refused in simulation is not counted, an unknown outcome is.
func TestFundRefusals(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	clk := &clock{time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)}
	chain := &fakeChain{inactive: map[string]bool{id(7): true},
		results: []gnochain.Result{{Error: "pqvault: refused", Broadcast: false}, {TxHash: "-"}},
		errs:    []error{nil, nil, errors.New("broadcast: timeout")}}
	e := newEnv(t, path, chain, clk, func(c *Config) { c.MaxPerDay = 10 })
	if w := e.do("POST", "/v1/fund", `{"id":"`+id(1)+`"}`); w.Code != 428 {
		t.Fatalf("no pow: %d", w.Code)
	}
	if w := e.fund(id(1), id(2)); w.Code != 403 || !strings.Contains(w.Body.String(), "another subject") {
		t.Fatalf("pow for another ID: %d %s", w.Code, w.Body)
	}
	if w := e.do("POST", "/v1/fund", `{"id":"g1abc","pow":{"challenge":"","nonce":"0"}}`); w.Code != 400 {
		t.Fatalf("address: %d", w.Code)
	}
	if w := e.fund(id(7), id(7)); w.Code != 422 || !strings.Contains(w.Body.String(), "not an active") {
		t.Fatalf("inactive: %d %s", w.Code, w.Body)
	}
	if len(chain.calls) != 0 {
		t.Fatal("a refused request reached the chain")
	}
	// Refused in simulation: released, so the identity can try again.
	if w := e.fund(id(1), id(1)); w.Code != 422 {
		t.Fatalf("simulation refusal: %d %s", w.Code, w.Body)
	}
	if w := e.fund(id(1), id(1)); w.Code != 200 {
		t.Fatalf("retry after a refusal: %d %s", w.Code, w.Body)
	}
	// Unknown outcome: counted as funded.
	if w := e.fund(id(3), id(3)); w.Code != 502 {
		t.Fatalf("node error: %d %s", w.Code, w.Body)
	}
	if w := e.fund(id(3), id(3)); w.Code != 409 || !strings.Contains(w.Body.String(), `"status":"unknown"`) {
		t.Fatalf("after an unknown outcome: %d %s", w.Code, w.Body)
	}
}

// TestPendingAtCrash: an entry still pending when the process died counts
// as funded (unknown) after a restart.
func TestPendingAtCrash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	clk := &clock{time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)}
	l, _ := OpenLedger(path, clk.now)
	if err := l.Reserve(id(4), 10, 10); err != nil {
		t.Fatal(err)
	}
	l2, err := OpenLedger(path, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	if f, ok := l2.Get(id(4)); !ok || f.Status != "unknown" {
		t.Fatalf("%+v %v", f, ok)
	}
	if err := l2.Reserve(id(4), 10, 10); !errors.Is(err, errFunded) {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLedger(path, clk.now); err == nil {
		t.Fatal("a corrupt state file must stop the start")
	}
}

func TestConfigAndCORS(t *testing.T) {
	if _, err := LoadConfig(func(k string) string {
		if k == "FUNDER_STATE_FILE" {
			return "none"
		}
		return ""
	}); err == nil {
		t.Fatal("a funder without a state file must not start")
	}
	if _, err := LoadConfig(func(k string) string {
		if k == "FUNDER_ALLOWED_ORIGINS" {
			return "*"
		}
		return ""
	}); err == nil {
		t.Fatal(`"*" accepted`)
	}
	e := newEnv(t, filepath.Join(t.TempDir(), "s.json"), &fakeChain{}, &clock{time.Now()}, nil)
	if w := e.do("OPTIONS", "/v1/fund", "", "Origin", "http://localhost:5288"); w.Code != 403 {
		t.Fatalf("default CORS: %d", w.Code)
	}
	e = newEnv(t, filepath.Join(t.TempDir(), "s.json"), &fakeChain{}, &clock{time.Now()}, func(c *Config) {
		c.AllowedOrigins = []string{"https://demo.example"}
	})
	if w := e.do("OPTIONS", "/v1/fund", "", "Origin", "https://demo.example"); w.Code != 204 {
		t.Fatalf("listed origin: %d", w.Code)
	}
	w := e.do("GET", "/v1/health", "")
	if w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte(`"remaining":3`)) {
		t.Fatalf("health: %d %s", w.Code, w.Body)
	}
}

// solved asks for a challenge for subject and returns the fund body.
func (e *env) solved(target, subject string) string {
	e.t.Helper()
	w := e.do("POST", "/v1/challenge", `{"action":"fund","subject":"`+subject+`"}`)
	if w.Code != 200 {
		e.t.Fatalf("challenge: %d %s", w.Code, w.Body)
	}
	var ch struct{ Challenge string }
	_ = json.Unmarshal(w.Body.Bytes(), &ch)
	tok, _ := base64.StdEncoding.DecodeString(ch.Challenge)
	body, _ := json.Marshal(map[string]any{"id": target, "pow": map[string]string{
		"challenge": ch.Challenge, "nonce": strconv.FormatUint(guard.Solve(tok, int(tok[2])), 10)}})
	return string(body)
}

// TestNotBroadcastIsReleased: a simulation RPC failure (nothing was sent)
// releases the reservation and the proof of work, so the same request
// succeeds on retry; a broadcast error keeps the identity reserved.
func TestNotBroadcastIsReleased(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	clk := &clock{time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)}
	chain := &fakeChain{errs: []error{fmt.Errorf("simulation: connection refused (%w)", gnochain.ErrNotBroadcast)}}
	e := newEnv(t, path, chain, clk, nil)
	body := e.solved(id(1), id(1))
	if w := e.do("POST", "/v1/fund", body); w.Code != 502 || !strings.Contains(w.Body.String(), "nothing was sent") {
		t.Fatalf("not broadcast: %d %s", w.Code, w.Body)
	}
	if _, ok := e.chainLedger(t).Get(id(1)); ok {
		t.Fatal("an identity whose deposit was never broadcast stays reserved")
	}
	if w := e.do("POST", "/v1/fund", body); w.Code != 200 {
		t.Fatalf("retry with the same solution: %d %s", w.Code, w.Body)
	}
	if _, today := e.chainLedger(t).Counts(); today != 1 {
		t.Fatalf("today %d, want 1", today)
	}
}

func (e *env) chainLedger(t *testing.T) *Ledger {
	t.Helper()
	l, err := OpenLedger(e.path, e.clk.now)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// TestReleaseAcrossMidnight: a reservation made on day D and released on
// D+1 does not lower D+1's count.
func TestReleaseAcrossMidnight(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	clk := &clock{time.Date(2026, 12, 7, 23, 59, 50, 0, time.UTC)}
	l, _ := OpenLedger(path, clk.now)
	if err := l.Reserve(id(1), 10, 1); err != nil { // day D, its last seconds
		t.Fatal(err)
	}
	clk.t = clk.t.Add(20 * time.Second) // D+1
	if err := l.Reserve(id(2), 10, 1); err != nil {
		t.Fatal(err)
	}
	if err := l.Release(id(1)); err != nil { // D's deposit refused after midnight
		t.Fatal(err)
	}
	if _, today := l.Counts(); today != 1 {
		t.Fatalf("D+1's count is %d after releasing D's reservation, want 1", today)
	}
	if err := l.Reserve(id(3), 10, 1); !errors.Is(err, errDayCap) {
		t.Fatalf("D+1's cap of 1 is used: %v", err)
	}
	if err := l.Release(id(2)); err != nil { // the same day: decremented
		t.Fatal(err)
	}
	if _, today := l.Counts(); today != 0 {
		t.Fatalf("today %d, want 0", today)
	}
}

// TestCapRefusalKeepsChallenge: refused for the day's cap, the solved
// challenge is not spent; it is accepted the next day (still within its
// lifetime) and spent then.
func TestCapRefusalKeepsChallenge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	clk := &clock{time.Date(2026, 12, 7, 23, 58, 0, 0, time.UTC)}
	chain := &fakeChain{}
	e := newEnv(t, path, chain, clk, func(c *Config) { c.MaxPerDay = 1 })
	if w := e.fund(id(1), id(1)); w.Code != 200 {
		t.Fatal(w.Code)
	}
	body := e.solved(id(2), id(2))
	if w := e.do("POST", "/v1/fund", body); w.Code != 429 {
		t.Fatalf("over the day cap: %d %s", w.Code, w.Body)
	}
	clk.t = clk.t.Add(3 * time.Minute) // next UTC day, the 10-minute challenge still valid
	if w := e.do("POST", "/v1/fund", body); w.Code != 200 {
		t.Fatalf("the same solution the next day: %d %s", w.Code, w.Body)
	}
	if w := e.do("POST", "/v1/fund", strings.Replace(body, id(2), id(2), 1)); w.Code != 409 {
		t.Fatalf("funded: %d", w.Code)
	}
}

// TestReconcile: failed-in-block entries are released, unknown ones with a
// vault balance become funded, empty ones are kept unless -release-empty,
// recent ones are left alone; and a running funder's lock stops it.
func TestReconcile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	clk := &clock{time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)}
	l, _ := OpenLedger(path, clk.now)
	for i := 1; i <= 4; i++ {
		_ = l.Reserve(id(i), 10, 10)
	}
	_ = l.Finish(id(1), "unknown", "dHg=", 12) // failed in its block
	_ = l.Finish(id(2), "unknown", "", 0)      // unknown, vault has coins
	_ = l.Finish(id(3), "unknown", "", 0)      // unknown, vault empty
	clk.t = clk.t.Add(time.Hour)
	_ = l.Reserve(id(5), 10, 10)
	_ = l.Finish(id(5), "unknown", "", 0) // recent
	vault := vaultReader{id(2): 1_000_000}
	var out bytes.Buffer
	if err := Reconcile(l, vault, "gno.land/r/x/pqvault", 10*time.Minute, false, clk.now, &out); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{id(2): "funded", id(3): "unknown", id(4): "pending", id(5): "unknown"}
	for k, st := range want {
		if f, ok := l.Get(k); !ok || f.Status != st {
			t.Errorf("%s: %+v %v, want %s\n%s", k, f, ok, st, out.String())
		}
	}
	if _, ok := l.Get(id(1)); ok {
		t.Error("a deposit that failed in its block must be released")
	}
	if err := Reconcile(l, vault, "gno.land/r/x/pqvault", 10*time.Minute, true, clk.now, &out); err != nil {
		t.Fatal(err)
	}
	if _, ok := l.Get(id(3)); ok {
		t.Error("-release-empty must release an empty unknown entry")
	}
	if f, _ := l.Get(id(5)); f.Status != "unknown" {
		t.Error("a recent entry was touched")
	}
	lk, err := lockState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer lk.Close()
	if _, err := lockState(path); err == nil || !strings.Contains(err.Error(), "locked") {
		t.Fatalf("a second holder of the state file: %v", err)
	}
}

type vaultReader map[string]int64

func (v vaultReader) QEval(_, expr string) (string, error) {
	id, _ := strconv.Unquote(strings.TrimSuffix(strings.TrimPrefix(expr, "BalanceOf("), ")"))
	return "(" + strconv.FormatInt(v[id], 10) + " int64)", nil
}
