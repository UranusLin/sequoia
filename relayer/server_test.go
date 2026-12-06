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
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gnolang/gno/tm2/pkg/crypto/bip39"

	"sequoia/relayer/internal/gnochain"
	"sequoia/relayer/internal/guard"
)

// fakeChain records calls in order. gate, if set, blocks each Submit until
// a value arrives, so tests can hold the worker.
type fakeChain struct {
	mu       sync.Mutex
	calls    []string
	running  int
	maxRun   int
	gate     chan struct{}
	fail     string // simulated realm panic
	nodeErr  error  // node failure: outcome unknown, or wrapping gnochain.ErrNotBroadcast
	simulate []bool
}

func (f *fakeChain) Submit(_ context.Context, c *Checked, simulate bool) (Result, error) {
	f.mu.Lock()
	f.running++
	f.maxRun = max(f.maxRun, f.running)
	f.calls = append(f.calls, c.Args[1])
	f.simulate = append(f.simulate, simulate)
	f.mu.Unlock()
	if f.gate != nil {
		<-f.gate
	}
	f.mu.Lock()
	f.running--
	f.mu.Unlock()
	if f.nodeErr != nil {
		return Result{}, f.nodeErr
	}
	if f.fail != "" {
		return Result{GasUsed: 49_000_000, Error: f.fail}, nil
	}
	return Result{TxHash: "aGFzaA==", Height: 7, GasUsed: 54_000_000, Broadcast: true, UgnotSpent: 1_100_000}, nil
}

func (f *fakeChain) Address() string         { return testAddr }
func (f *fakeChain) Balance() (int64, error) { return 5_000_000, nil }
func (f *fakeChain) Height() (int64, error)  { return 42, nil }

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time      { return c.t }
func (c *fakeClock) add(d time.Duration) { c.t = c.t.Add(d) }
func newClock() *fakeClock               { return &fakeClock{t: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)} }

func testMnemonic(t *testing.T) string {
	t.Helper()
	ent, err := bip39.NewEntropy(256)
	if err != nil {
		t.Fatal(err)
	}
	m, err := bip39.NewMnemonic(ent)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// testPoWBits keeps the tests' proofs of work cheap.
const testPoWBits = 6

func testConfig() Config {
	c, err := LoadConfig(func(string) string { return "" })
	if err != nil {
		panic(err)
	}
	c.Realms = testRealms
	c.IPBurst, c.IPPerMin = 100, 100
	c.GlobalBurst, c.GlobalPerMin = 100, 100
	c.PoWDifficulty = testPoWBits
	return c
}

func newTestServer(t *testing.T, cfg Config, chain *fakeChain) (*Server, *bytes.Buffer) {
	t.Helper()
	return newTestServerInfo(t, cfg, chain, chain)
}

func newTestServerInfo(t *testing.T, cfg Config, chain Chain, info ChainInfo) (*Server, *bytes.Buffer) {
	t.Helper()
	s, logs, _ := newTestServerClock(t, cfg, chain, info)
	return s, logs
}

func newTestServerClock(t *testing.T, cfg Config, chain Chain, info ChainInfo) (*Server, *bytes.Buffer, *fakeClock) {
	t.Helper()
	v, err := NewValidator(DefaultAllowlist(), cfg.Realms, cfg.Allow128f)
	if err != nil {
		t.Fatal(err)
	}
	logs := &bytes.Buffer{}
	clk := newClock()
	q := NewQueue(chain, cfg.QueueSize, cfg.Simulate)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go q.Run(ctx)
	budget := guard.NewBudget(clk.now, cfg.DailyGas, cfg.DailyUgnot)
	budget.SetClassLimit("register", cfg.DailyGasRegister, cfg.DailyUgnotRegister)
	pow, err := guard.NewPoW(clk.now, cfg.PoWDifficulty, cfg.PoWTTL, cfg.PoWMaxOutstanding)
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(cfg, DefaultAllowlist(), v,
		guard.NewRateLimiter(clk.now, cfg.IPPerMin, cfg.IPBurst, cfg.GlobalPerMin, cfg.GlobalBurst),
		budget, pow, q, info,
		slog.New(slog.NewJSONHandler(logs, nil)), clk.now)
	return s, logs, clk
}

func postBody(text string) string {
	b, _ := json.Marshal(relayRequest{Realm: "pqboard", Func: "Post", Args: []string{testSID, text, "100", b64n(sigSize128)}})
	return string(b)
}

func do(h http.Handler, method, path, body string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "203.0.113.9:5555"
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestRelayOK(t *testing.T) {
	chain := &fakeChain{}
	s, logs := newTestServer(t, testConfig(), chain)
	w := do(s.Handler(), "POST", "/v1/relay", postBody("hi"))
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	var res Result
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || res.TxHash == "" || res.GasUsed != 54_000_000 {
		t.Fatalf("result %s", w.Body)
	}
	if len(chain.simulate) != 1 || !chain.simulate[0] {
		t.Fatal("simulation is on by default")
	}
	// Logs carry sizes and the identity, never the 10 KB signature.
	if strings.Contains(logs.String(), b64n(sigSize128)[:200]) || !strings.Contains(logs.String(), testSID) ||
		!strings.Contains(logs.String(), "10476") {
		t.Fatalf("logs: %s", logs)
	}
	if st := s.budget.Status(); st.GasUsed != 54_000_000 || st.UgnotSpent != 1_100_000 {
		t.Fatalf("budget not settled: %+v", st)
	}
}

func TestRelayChainFailure(t *testing.T) {
	chain := &fakeChain{fail: "pqid: signature does not verify"}
	s, _ := newTestServer(t, testConfig(), chain)
	w := do(s.Handler(), "POST", "/v1/relay", postBody("hi"))
	if w.Code != 422 || !strings.Contains(w.Body.String(), "signature does not verify") {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	if st := s.budget.Status(); st.GasUsed != 0 || st.UgnotSpent != 0 {
		t.Fatalf("a call refused in simulation spends nothing: %+v", st)
	}
}

func TestRelayRejections(t *testing.T) {
	cfg := testConfig()
	s, _ := newTestServer(t, cfg, &fakeChain{})
	h := s.Handler()
	cases := []struct {
		name, body string
		status     int
	}{
		{"not allowlisted", `{"realm":"pqvault","func":"Deposit","args":["` + testSID + `"]}`, 403},
		{"send field", `{"realm":"pqboard","func":"Post","args":[],"send":"1ugnot"}`, 400},
		{"numbers not strings", `{"realm":"pqcouncil","func":"Approve","args":[0,0]}`, 400},
		{"not json", `hello`, 400},
		{"too large", `{"realm":"pqboard","func":"Post","args":["` + strings.Repeat("a", 70_000) + `"]}`, 413},
	}
	for _, c := range cases {
		if w := do(h, "POST", "/v1/relay", c.body); w.Code != c.status {
			t.Errorf("%s: status %d, want %d: %s", c.name, w.Code, c.status, w.Body)
		}
	}
	// Chunked body without Content-Length is cut by MaxBytesReader.
	r := httptest.NewRequest("POST", "/v1/relay", io.MultiReader(strings.NewReader(`{"realm":"`), strings.NewReader(strings.Repeat("a", 70_000))))
	r.ContentLength = -1
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 413 {
		t.Errorf("chunked oversized body: %d", w.Code)
	}
}

func TestLargestValidBodyFits(t *testing.T) {
	cfg := testConfig()
	cfg.Allow128f = true
	s, _ := newTestServer(t, cfg, &fakeChain{})
	big := b64n(sigSize128f)
	b, _ := json.Marshal(relayRequest{Realm: testRealms["pqid"], Func: "Rotate",
		Args: []string{testSID, param128f, b64n(pkSize), "9223372036854775807", big, big}})
	if int64(len(b)) > cfg.MaxBodyBytes {
		t.Fatalf("a two-signature 128f Rotate (%d bytes) exceeds the default body cap", len(b))
	}
	if w := do(s.Handler(), "POST", "/v1/relay", string(b)); w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
}

func TestRelayRateLimit429(t *testing.T) {
	cfg := testConfig()
	cfg.IPBurst, cfg.IPPerMin = 2, 1
	s, _ := newTestServer(t, cfg, &fakeChain{})
	h := s.Handler()
	for i := range 2 {
		if w := do(h, "POST", "/v1/relay", postBody("hi")); w.Code != 200 {
			t.Fatalf("request %d: %d", i, w.Code)
		}
	}
	w := do(h, "POST", "/v1/relay", postBody("hi"))
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("status %d, Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}
	// Another client is not affected; with no trusted proxy, X-Forwarded-For is ignored.
	if w := do(h, "POST", "/v1/relay", postBody("hi"), "X-Forwarded-For", "198.51.100.1"); w.Code != 429 {
		t.Fatalf("spoofed X-Forwarded-For must not reset the limit: %d", w.Code)
	}
	other, _ := guard.ParseTrustedProxies("192.0.2.0/24")
	s.cfg.TrustedProxies = other
	if w := do(h, "POST", "/v1/relay", postBody("hi"), "X-Forwarded-For", "198.51.100.1"); w.Code != 429 {
		t.Fatalf("X-Forwarded-For from a peer that is not a trusted proxy must be ignored: %d", w.Code)
	}
	s.cfg.TrustedProxies, _ = guard.ParseTrustedProxies("203.0.113.9")
	if w := do(h, "POST", "/v1/relay", postBody("hi"), "X-Forwarded-For", "198.51.100.1"); w.Code != 200 {
		t.Fatalf("behind a trusted proxy, the forwarded client has its own bucket: %d", w.Code)
	}
}

func TestRelayBudget429(t *testing.T) {
	cfg := testConfig()
	cfg.DailyGas = 100_000_000 // one Post reserves 90 M
	s, _ := newTestServer(t, cfg, &fakeChain{})
	h := s.Handler()
	if w := do(h, "POST", "/v1/relay", postBody("hi")); w.Code != 200 {
		t.Fatal(w.Code)
	}
	w := do(h, "POST", "/v1/relay", postBody("hi"))
	if w.Code != 429 || !strings.Contains(w.Body.String(), "budget") {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
}

// TestQueueOrder holds the worker, queues calls, and checks they run one at
// a time, in arrival order, and that a full queue answers 429.
func TestQueueOrder(t *testing.T) {
	cfg := testConfig()
	cfg.QueueSize = 3
	chain := &fakeChain{gate: make(chan struct{})}
	s, _ := newTestServer(t, cfg, chain)
	h := s.Handler()

	var wg sync.WaitGroup
	codes := make([]int, 4)
	send := func(i int) {
		defer wg.Done()
		codes[i] = do(h, "POST", "/v1/relay", postBody(string(rune('a'+i)))).Code
	}
	wg.Add(1)
	go send(0)
	waitFor(t, func() bool { chain.mu.Lock(); defer chain.mu.Unlock(); return len(chain.calls) == 1 })
	for i := 1; i <= 3; i++ { // fill the queue (size 3) while "a" runs
		wg.Add(1)
		go send(i)
		waitFor(t, func() bool { return s.queue.Len() == i })
	}
	if w := do(h, "POST", "/v1/relay", postBody("overflow")); w.Code != 429 {
		t.Fatalf("full queue: %d", w.Code)
	}
	for range 4 {
		chain.gate <- struct{}{}
	}
	wg.Wait()
	if got := strings.Join(chain.calls, ""); got != "abcd" {
		t.Fatalf("order %q, want abcd", got)
	}
	if chain.maxRun != 1 {
		t.Fatalf("%d submissions ran at once", chain.maxRun)
	}
	for i, c := range codes {
		if c != 200 {
			t.Fatalf("request %d: %d", i, c)
		}
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for range 200 {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("timed out")
}

func TestCORS(t *testing.T) {
	cfg := testConfig()
	cfg.AllowedOrigins = []string{"https://demo.example"}
	s, _ := newTestServer(t, cfg, &fakeChain{})
	h := s.Handler()
	w := do(h, "OPTIONS", "/v1/relay", "", "Origin", "https://demo.example")
	if w.Code != 204 || w.Header().Get("Access-Control-Allow-Origin") != "https://demo.example" {
		t.Fatalf("allowed preflight: %d %v", w.Code, w.Header())
	}
	w = do(h, "OPTIONS", "/v1/relay", "", "Origin", "https://evil.example")
	if w.Code != 403 || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("other origin: %d %v", w.Code, w.Header())
	}
	w = do(h, "GET", "/v1/config", "", "Origin", "https://evil.example")
	if w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("no CORS header for another origin")
	}
	if _, err := LoadConfig(func(k string) string {
		if k == "RELAYER_ALLOWED_ORIGINS" {
			return "*"
		}
		return ""
	}); err == nil {
		t.Fatal(`"*" must be refused`)
	}
}

// TestHealthAndConfigShowNoSecrets builds the real GnoChain from a mnemonic
// (its RPC points nowhere) and checks that no response contains it.
func TestHealthAndConfigShowNoSecrets(t *testing.T) {
	mnemonic := testMnemonic(t)
	env := map[string]string{"RELAYER_MNEMONIC": mnemonic, "RELAYER_KEY_PASSWORD": "hunter2"}
	ks := gnochain.LoadKeySource("RELAYER", func(k string) string { return env[k] }, func(k string) error { delete(env, k); return nil })
	if ks.Mnemonic != mnemonic || len(env) != 0 {
		t.Fatalf("key variables must be read, then removed from the environment: %v", env)
	}
	gc, err := gnochain.New("http://127.0.0.1:1", "dev", "1000000ugnot", "2000000ugnot", gnochain.KeySource{Mnemonic: ks.Mnemonic})
	if err != nil {
		t.Fatal(err)
	}
	s, logs := newTestServerInfo(t, testConfig(), &fakeChain{}, gc)
	words := strings.Fields(mnemonic)
	for _, p := range []string{"/v1/health", "/v1/config"} {
		w := do(s.Handler(), "GET", p, "")
		body := w.Body.String()
		if strings.Contains(body, strings.Join(words[:3], " ")) || strings.Contains(body, "hunter2") {
			t.Fatalf("%s leaks a secret", p)
		}
		if !strings.Contains(body, gc.Address()) {
			t.Fatalf("%s: no relayer address: %s", p, body)
		}
	}
	if w := do(s.Handler(), "GET", "/v1/health", ""); w.Code != 503 || !strings.Contains(w.Body.String(), `"chainReachable":false`) {
		t.Fatalf("unreachable node: %d %s", w.Code, w.Body)
	}
	if strings.Contains(logs.String(), words[0]+" "+words[1]) {
		t.Fatal("mnemonic in logs")
	}
	w := do(s.Handler(), "GET", "/v1/config", "")
	var pc publicConfig
	if err := json.Unmarshal(w.Body.Bytes(), &pc); err != nil || len(pc.Allowlist) != 8 || pc.Realms["pqboard"] != "gno.land/r/ns/pqboard" {
		t.Fatalf("config: %s", w.Body)
	}
}

func TestRelayNodeError(t *testing.T) {
	cfg := testConfig()
	s, _ := newTestServer(t, cfg, &fakeChain{nodeErr: errors.New("connection refused")})
	w := do(s.Handler(), "POST", "/v1/relay", postBody("hi"))
	if w.Code != 502 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	// Unknown outcome: the whole reservation (gas cap; fee + deposit cap) is charged.
	if st := s.budget.Status(); st.GasUsed != 90_000_000 || st.UgnotSpent != 3_000_000 {
		t.Fatalf("budget %+v", st)
	}
}

// TestHostileInputStaysSmall sends a huge realm name and a signature where
// the parameter set belongs, and checks that neither the response nor the
// log echoes them.
func TestHostileInputStaysSmall(t *testing.T) {
	s, logs := newTestServer(t, testConfig(), &fakeChain{})
	sig := b64n(sigSize128)
	bodies := []string{
		`{"realm":"` + strings.Repeat("r", 50_000) + `","func":"Post","args":[]}`,
		`{"realm":"pqid","func":"` + strings.Repeat("f", 50_000) + `","args":[]}`,
		`{"realm":"pqid","func":"Register","args":["` + sig + `","x","1","` + sig + `"]}`,
		`{"realm":"pqid","` + strings.Repeat("k", 50_000) + `":1}`,
	}
	for i, b := range bodies {
		w := do(s.Handler(), "POST", "/v1/relay", b)
		if w.Code < 400 || w.Body.Len() > 400 {
			t.Errorf("body %d: status %d, %d-byte response", i, w.Code, w.Body.Len())
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if len(line) > 600 {
			t.Errorf("%d-byte log line", len(line))
		}
	}
	if strings.Contains(logs.String(), sig[:100]) {
		t.Error("signature in logs")
	}
}

// registerBody is a Register request for pk, with pow if given.
func registerBody(pk string, pow *powSolution) string {
	b, _ := json.Marshal(relayRequest{Realm: "pqid", Func: "Register", Args: []string{param128s, pk, "100", b64n(sigSize128)}, PoW: pow})
	return string(b)
}

// solveFor asks the server for a challenge for pk and solves it.
func solveFor(t *testing.T, h http.Handler, pk string) *powSolution {
	t.Helper()
	w := do(h, "POST", "/v1/challenge", `{"action":"register","subject":"`+pk+`"}`)
	if w.Code != 200 {
		t.Fatalf("challenge: %d %s", w.Code, w.Body)
	}
	var ch struct {
		Challenge  string `json:"challenge"`
		Difficulty int    `json:"difficulty"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &ch); err != nil || ch.Difficulty != testPoWBits {
		t.Fatalf("challenge: %s", w.Body)
	}
	tok, _ := base64.StdEncoding.DecodeString(ch.Challenge)
	return &powSolution{Challenge: ch.Challenge, Nonce: strconv.FormatUint(guard.Solve(tok, ch.Difficulty), 10)}
}

// TestRegisterNeedsPoW: Register is refused without a proof of work bound
// to its public key, before any budget is held or the chain is called; a
// solved challenge is accepted once.
func TestRegisterNeedsPoW(t *testing.T) {
	chain := &fakeChain{}
	s, _ := newTestServer(t, testConfig(), chain)
	h := s.Handler()
	pkA := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	pkB := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	before := s.budget.Status()

	if w := do(h, "POST", "/v1/relay", registerBody(pkA, nil)); w.Code != 428 || !strings.Contains(w.Body.String(), "proof of work") {
		t.Fatalf("no pow: %d %s", w.Code, w.Body)
	}
	solB := solveFor(t, h, pkB)
	if w := do(h, "POST", "/v1/relay", registerBody(pkA, solB)); w.Code != 403 || !strings.Contains(w.Body.String(), "another subject") {
		t.Fatalf("pow for another key: %d %s", w.Code, w.Body)
	}
	solA := solveFor(t, h, pkA)
	wrong := *solA
	n, _ := strconv.ParseUint(solA.Nonce, 10, 64)
	tok, _ := base64.StdEncoding.DecodeString(solA.Challenge)
	for guard.Solves(tok, n, testPoWBits) {
		n++
	}
	wrong.Nonce = strconv.FormatUint(n, 10)
	if w := do(h, "POST", "/v1/relay", registerBody(pkA, &wrong)); w.Code != 403 || !strings.Contains(w.Body.String(), "does not solve") {
		t.Fatalf("wrong nonce: %d %s", w.Code, w.Body)
	}
	if after := s.budget.Status(); len(chain.calls) != 0 || after.GasRemaining != before.GasRemaining || after.Classes["register"].GasRemaining != before.Classes["register"].GasRemaining {
		t.Fatalf("a refused proof of work reached the chain (%d calls) or the budget", len(chain.calls))
	}
	if w := do(h, "POST", "/v1/relay", registerBody(pkA, solA)); w.Code != 200 {
		t.Fatalf("valid pow: %d %s", w.Code, w.Body)
	}
	if w := do(h, "POST", "/v1/relay", registerBody(pkA, solA)); w.Code != 403 || !strings.Contains(w.Body.String(), "already used") {
		t.Fatalf("replayed pow: %d %s", w.Code, w.Body)
	}
	// Other calls need none.
	if w := do(h, "POST", "/v1/relay", postBody("hi")); w.Code != 200 {
		t.Fatalf("post: %d %s", w.Code, w.Body)
	}
	for _, body := range []string{`{"action":"fund","subject":"` + pkA + `"}`, `{"action":"register","subject":"x"}`, `{"action":"register"}`, `{}`} {
		if w := do(h, "POST", "/v1/challenge", body); w.Code != 400 {
			t.Errorf("challenge %s: %d", body, w.Code)
		}
	}
}

// TestRegisterSubBudget: when the day's register budget is spent,
// registrations are refused but posts still go through.
func TestRegisterSubBudget(t *testing.T) {
	cfg := testConfig()
	cfg.DailyGasRegister = 80_000_000 // one Register's gas cap
	s, _ := newTestServer(t, cfg, &fakeChain{})
	h := s.Handler()
	for i, want := range []int{200, 429} {
		pk := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(10 + i)}, 32))
		w := do(h, "POST", "/v1/relay", registerBody(pk, solveFor(t, h, pk)))
		if w.Code != want {
			t.Fatalf("register %d: %d %s", i, w.Code, w.Body)
		}
		if want == 429 && !strings.Contains(w.Body.String(), "budget for Register") {
			t.Fatalf("register refusal: %s", w.Body)
		}
	}
	if w := do(h, "POST", "/v1/relay", postBody("still served")); w.Code != 200 {
		t.Fatalf("post after the register budget is spent: %d %s", w.Code, w.Body)
	}
}

// TestStrictDefaults: by default no browser origin may call the relayer,
// and the budget is kept in a state file.
func TestStrictDefaults(t *testing.T) {
	c, err := LoadConfig(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if len(c.AllowedOrigins) != 0 || c.StateFile == "" || c.PoWDifficulty != DefaultPoWBits {
		t.Fatalf("defaults: %+v", c)
	}
	c.Realms = testRealms
	s, _ := newTestServer(t, c, &fakeChain{})
	for _, o := range []string{"http://localhost:5173", "http://localhost:3000", "http://localhost:5288"} {
		w := do(s.Handler(), "OPTIONS", "/v1/relay", "", "Origin", o, "Access-Control-Request-Method", "POST")
		if w.Code != 403 || w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("default CORS allowed %s", o)
		}
	}
	c2, _ := LoadConfig(func(k string) string {
		if k == "RELAYER_STATE_FILE" {
			return "none"
		}
		return ""
	})
	if c2.StateFile != "" {
		t.Fatal(`RELAYER_STATE_FILE=none must keep the budget in memory`)
	}
}

// doFrom sends a request from the given TCP peer address.
func doFrom(h http.Handler, peer, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = peer
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// TestGarbageFromOneSlash64DoesNotDrainGlobal: one client rotating through
// the addresses of its IPv6 /64 shares one bucket, and neither its refused
// requests nor its malformed ones spend the global bucket, so another
// client is still served.
func TestGarbageFromOneSlash64DoesNotDrainGlobal(t *testing.T) {
	cfg := testConfig()
	cfg.IPBurst, cfg.IPPerMin = 3, 1
	cfg.GlobalBurst, cfg.GlobalPerMin = 5, 1
	chain := &fakeChain{}
	s, _ := newTestServer(t, cfg, chain)
	h := s.Handler()
	codes := map[int]int{}
	for i := range 500 {
		peer := "[2001:db8:1:2:" + strconv.FormatInt(int64(i), 16) + "::1]:4000"
		body := []string{"{", `{"realm":"pqboard"}`, `{"realm":"nope","func":"X","args":[]}`, postBody("hi")}[i%4]
		codes[doFrom(h, peer, "POST", "/v1/relay", body).Code]++
	}
	if codes[429] < 490 {
		t.Fatalf("500 requests from one /64: %v, want all but its burst refused", codes)
	}
	for i := range 3 {
		if w := doFrom(h, "198.51.100."+strconv.Itoa(i+1)+":1", "POST", "/v1/relay", postBody("hi")); w.Code != 200 {
			t.Fatalf("another client after the /64 flood: %d %s", w.Code, w.Body)
		}
	}
	// Malformed requests from many IPv4 clients do not spend global tokens either.
	for i := range 50 {
		doFrom(h, "192.0.2."+strconv.Itoa(i+1)+":1", "POST", "/v1/relay", `{"realm":"pqboard","func":"Post","args":["x"]}`)
	}
	if w := doFrom(h, "198.51.100.200:1", "POST", "/v1/relay", postBody("hi")); w.Code != 200 {
		t.Fatalf("garbage from many clients drained the global bucket: %d %s", w.Code, w.Body)
	}
	if n, _ := s.limiter.Tracked(); n > 60 {
		t.Fatalf("%d clients tracked", n)
	}
}

// TestSolvedChallengeSurvivesQueueRefusal: a Register refused because the
// queue is full keeps its proof of work; once it pays for a broadcast call
// it is spent.
func TestSolvedChallengeSurvivesQueueRefusal(t *testing.T) {
	pk := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{21}, 32))
	// Queue full: hold the worker with one post, fill the queue with another.
	cfg2 := testConfig()
	cfg2.QueueSize = 1
	chain2 := &fakeChain{gate: make(chan struct{})}
	s2, _ := newTestServer(t, cfg2, chain2)
	h2 := s2.Handler()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); do(h2, "POST", "/v1/relay", postBody("a")) }()
	waitFor(t, func() bool { chain2.mu.Lock(); defer chain2.mu.Unlock(); return len(chain2.calls) == 1 })
	go func() { defer wg.Done(); do(h2, "POST", "/v1/relay", postBody("b")) }()
	waitFor(t, func() bool { return s2.queue.Len() == 1 })
	sol2 := solveFor(t, h2, pk)
	if w := do(h2, "POST", "/v1/relay", registerBody(pk, sol2)); w.Code != 429 || !strings.Contains(w.Body.String(), "queue") {
		t.Fatalf("register with a full queue: %d %s", w.Code, w.Body)
	}
	chain2.gate <- struct{}{}
	chain2.gate <- struct{}{}
	wg.Wait()
	close(chain2.gate)
	if w := do(h2, "POST", "/v1/relay", registerBody(pk, sol2)); w.Code != 200 {
		t.Fatalf("the same solution after the queue drained: %d %s", w.Code, w.Body)
	}
	if w := do(h2, "POST", "/v1/relay", registerBody(pk, sol2)); w.Code != 403 || !strings.Contains(w.Body.String(), "already used") {
		t.Fatalf("a solution that paid for a broadcast call is spent: %d %s", w.Code, w.Body)
	}
}

// TestSolvedChallengeBudgetThenRetry: refused for budget, the same solution
// is accepted once the budget allows it again.
func TestSolvedChallengeBudgetThenRetry(t *testing.T) {
	cfg := testConfig()
	cfg.DailyGasRegister = 80_000_000
	chain := &fakeChain{gate: make(chan struct{})}
	s, _ := newTestServer(t, cfg, chain)
	h := s.Handler()
	pk0 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{30}, 32))
	pk := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{31}, 32))
	sol := solveFor(t, h, pk)
	done := make(chan int)
	go func() { done <- do(h, "POST", "/v1/relay", registerBody(pk0, solveFor(t, h, pk0))).Code }()
	waitFor(t, func() bool { chain.mu.Lock(); defer chain.mu.Unlock(); return len(chain.calls) == 1 })
	// The first register holds the whole register budget while it runs.
	if w := do(h, "POST", "/v1/relay", registerBody(pk, sol)); w.Code != 429 {
		t.Fatalf("while the budget is held: %d %s", w.Code, w.Body)
	}
	chain.fail = "pqid: something" // the first one is refused in simulation: its reservation is released
	chain.gate <- struct{}{}
	if c := <-done; c != 422 {
		t.Fatalf("first register: %d", c)
	}
	chain.fail = ""
	close(chain.gate)
	if w := do(h, "POST", "/v1/relay", registerBody(pk, sol)); w.Code != 200 {
		t.Fatalf("the solution refused for budget must still be good: %d %s", w.Code, w.Body)
	}
}

// TestNotBroadcastRefundsOnce: a call refused in simulation, or failing
// before broadcast, costs nothing and gives its solution back once.
func TestNotBroadcastRefundsOnce(t *testing.T) {
	cfg := testConfig()
	chain := &fakeChain{nodeErr: fmt.Errorf("simulation: connection refused (%w)", gnochain.ErrNotBroadcast)}
	s, _ := newTestServer(t, cfg, chain)
	h := s.Handler()
	pk := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{40}, 32))
	sol := solveFor(t, h, pk)
	w := do(h, "POST", "/v1/relay", registerBody(pk, sol))
	if w.Code != 502 || !strings.Contains(w.Body.String(), "nothing was sent") {
		t.Fatalf("not broadcast: %d %s", w.Code, w.Body)
	}
	if st := s.budget.Status(); st.GasUsed != 0 || st.UgnotSpent != 0 {
		t.Fatalf("a call that was never broadcast was charged: %+v", st)
	}
	chain.nodeErr, chain.fail = nil, "pqid: invalid signature"
	if w := do(h, "POST", "/v1/relay", registerBody(pk, sol)); w.Code != 422 {
		t.Fatalf("second use (refunded once): %d %s", w.Code, w.Body)
	}
	if w := do(h, "POST", "/v1/relay", registerBody(pk, sol)); w.Code != 403 || !strings.Contains(w.Body.String(), "already used") {
		t.Fatalf("third use must be refused (one refund only): %d %s", w.Code, w.Body)
	}
}
