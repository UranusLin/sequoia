// Command funder is the Sequoia demo funder: it makes one fixed, small
// pqvault.Deposit for a visitor's own standalone pqid identity, so the
// website's Vault plate has something to withdraw. The relayer cannot do
// this: a deposit must carry coins, and the relayer never attaches coins.
//
// It is meant to be safe to run on a public testnet with a throwaway key:
//
//   - one deposit per pq1 identity, ever: the funded set is written to a
//     state file before each deposit is broadcast, so a restart or a crash
//     never pays an identity twice (an unknown outcome counts as funded);
//   - a total cap (identities ever) and a daily cap (per UTC day), also in
//     the state file;
//   - a proof of work bound to the identity (POST /v1/challenge), per-IP and
//     global rate limits, exact-origin CORS (none by default);
//   - the identity must be active in pqid; one deposit at a time from its
//     own key, which is not the relayer's.
//
// It holds no user key and gains nothing on chain. Registering identities
// is free through a relayer, so the caps are what bound the spend: set them
// to what you are willing to give away.
//
// Configuration is by FUNDER_* variables; see docs/relayer.md.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gnolang/gno/tm2/pkg/std"

	"sequoia/relayer/internal/gnochain"
	"sequoia/relayer/internal/guard"
)

// Config is everything the funder reads from its environment except the key.
type Config struct {
	Listen, RPCURL, ChainID, PQID, Vault, GasFee, MaxDeposit, StateFile string
	Amount, GasWanted                                                   int64
	MaxTotal, MaxPerDay                                                 int
	AllowedOrigins                                                      []string
	Simulate                                                            bool
	TrustedProxies                                                      guard.TrustedProxies
	IPPerMin, GlobalPerMin                                              float64
	IPBurst, GlobalBurst, QueueSize, MaxClients                         int
	PoWBits, PoWMaxOutstanding                                          int
	PoWTTL, RequestTimeout                                              time.Duration
}

// DefaultPoWBits matches the relayer's Register default.
const DefaultPoWBits = 21

// DefaultPoWTTLSec matches the relayer's: the website solves first, then
// asks for the deposit, so a slow solve must fit (see the relayer's config).
const DefaultPoWTTLSec = 600

func LoadConfig(getenv func(string) string) (Config, error) {
	var bad []string
	str := func(k, def string) string {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			return v
		}
		return def
	}
	num := func(k string, def int64) int64 {
		v := str(k, "")
		if v == "" {
			return def
		}
		n, err := strconv.ParseInt(strings.ReplaceAll(v, "_", ""), 10, 64)
		if err != nil || n < 0 {
			bad = append(bad, k)
		}
		return n
	}
	flt := func(k string, def float64) float64 {
		v := str(k, "")
		if v == "" {
			return def
		}
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f < 0 {
			bad = append(bad, k)
		}
		return f
	}
	boolean := func(k string, def bool) bool {
		v := str(k, "")
		if v == "" {
			return def
		}
		b, err := strconv.ParseBool(v)
		if err != nil {
			bad = append(bad, k)
		}
		return b
	}
	var origins []string
	for _, o := range strings.Split(str("FUNDER_ALLOWED_ORIGINS", ""), ",") {
		if o = strings.TrimSpace(o); o != "" {
			origins = append(origins, o)
		}
	}
	c := Config{
		Listen:            str("FUNDER_LISTEN", "127.0.0.1:8091"),
		RPCURL:            str("FUNDER_RPC_URL", "http://127.0.0.1:26657"),
		ChainID:           str("FUNDER_CHAIN_ID", "dev"),
		PQID:              str("FUNDER_PQID", "gno.land/r/slhgno/pqid"),
		Vault:             str("FUNDER_VAULT", "gno.land/r/slhgno/pqvault"),
		GasFee:            str("FUNDER_GAS_FEE", "1000000ugnot"),
		GasWanted:         num("FUNDER_GAS_WANTED", 30_000_000),
		MaxDeposit:        str("FUNDER_MAX_DEPOSIT", "1000000ugnot"),
		StateFile:         str("FUNDER_STATE_FILE", "funder-state.json"),
		Amount:            num("FUNDER_AMOUNT", 1_000_000),
		MaxTotal:          int(num("FUNDER_MAX_TOTAL", 200)),
		MaxPerDay:         int(num("FUNDER_MAX_PER_DAY", 50)),
		AllowedOrigins:    origins,
		Simulate:          boolean("FUNDER_SIMULATE", true),
		IPPerMin:          flt("FUNDER_IP_PER_MIN", 2),
		IPBurst:           int(num("FUNDER_IP_BURST", 2)),
		GlobalPerMin:      flt("FUNDER_GLOBAL_PER_MIN", 10),
		GlobalBurst:       int(num("FUNDER_GLOBAL_BURST", 5)),
		QueueSize:         int(num("FUNDER_QUEUE_SIZE", 4)),
		MaxClients:        int(num("FUNDER_MAX_TRACKED_CLIENTS", guard.DefaultMaxKeys)),
		PoWBits:           int(num("FUNDER_POW_BITS", DefaultPoWBits)),
		PoWTTL:            time.Duration(num("FUNDER_POW_TTL_SEC", DefaultPoWTTLSec)) * time.Second,
		PoWMaxOutstanding: int(num("FUNDER_POW_MAX_OUTSTANDING", 10_000)),
		RequestTimeout:    time.Duration(num("FUNDER_REQUEST_TIMEOUT_SEC", 90)) * time.Second,
	}
	if len(bad) > 0 {
		return c, fmt.Errorf("invalid value for %s", strings.Join(bad, ", "))
	}
	if str("FUNDER_TRUST_PROXY", "") != "" {
		return c, errors.New("FUNDER_TRUST_PROXY is replaced by FUNDER_TRUSTED_PROXIES: list the proxy addresses or networks whose X-Forwarded-For may be believed")
	}
	tp, err := guard.ParseTrustedProxies(getenv("FUNDER_TRUSTED_PROXIES"))
	if err != nil {
		return c, fmt.Errorf("FUNDER_TRUSTED_PROXIES: %v", err)
	}
	c.TrustedProxies = tp
	for _, o := range origins {
		if o == "*" {
			return c, errors.New(`FUNDER_ALLOWED_ORIGINS: list origins explicitly, "*" is not accepted`)
		}
	}
	switch {
	case c.Amount <= 0 || c.MaxTotal < 1 || c.MaxPerDay < 1:
		return c, errors.New("FUNDER_AMOUNT, FUNDER_MAX_TOTAL and FUNDER_MAX_PER_DAY must be positive")
	case c.StateFile == "" || c.StateFile == "none":
		return c, errors.New("FUNDER_STATE_FILE is required: without it a restart would fund identities again")
	case c.PoWBits < 1 || c.PoWBits > guard.MaxDifficulty:
		return c, errors.New("FUNDER_POW_BITS must be 1 to 40")
	case c.IPBurst < 1 || c.GlobalBurst < 1 || c.QueueSize < 1 || c.MaxClients < 1 || c.PoWTTL < 10*time.Second || c.PoWMaxOutstanding < 1:
		return c, errors.New("burst sizes, queue size, tracked clients and proof-of-work bounds must be positive (lifetime at least 10 s)")
	}
	return c, nil
}

// Chain is what the funder needs from the node.
type Chain interface {
	Address() string
	Balance() (int64, error)
	Height() (int64, error)
	QEval(pkgPath, expr string) (string, error)
	Submit(ctx context.Context, c gnochain.Call, simulate bool) (gnochain.Result, error)
}

// Ledger is the persisted record: every identity ever funded (or whose
// deposit had an unknown outcome), and today's count.
type Ledger struct {
	mu   sync.Mutex
	path string
	now  guard.Clock
	st   ledgerState
}

type ledgerState struct {
	Funded map[string]Funding `json:"funded"`
	Day    string             `json:"day"`
	Today  int                `json:"today"`
}

// Funding is one identity's entry.
type Funding struct {
	Status string `json:"status"` // "pending" (written before broadcast), "funded", "unknown"
	At     string `json:"at"`     // when it was reserved (RFC 3339, UTC): its day is the day it counts against
	TxHash string `json:"txHash,omitempty"`
	Height int64  `json:"height,omitempty"`
	Note   string `json:"note,omitempty"` // set by reconcile
}

// day is the UTC day the reservation counts against.
func (f Funding) day() string {
	if len(f.At) >= len(time.DateOnly) {
		return f.At[:len(time.DateOnly)]
	}
	return ""
}

func OpenLedger(path string, now guard.Clock) (*Ledger, error) {
	l := &Ledger{path: path, now: now, st: ledgerState{Funded: map[string]Funding{}}}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(data, &l.st); err != nil {
			return nil, fmt.Errorf("funder state %s: %v", path, err)
		}
		if l.st.Funded == nil {
			l.st.Funded = map[string]Funding{}
		}
		// A deposit still pending when the process stopped may have landed.
		for id, f := range l.st.Funded {
			if f.Status == "pending" {
				f.Status = "unknown"
				l.st.Funded[id] = f
			}
		}
	}
	return l, l.saveLocked()
}

var (
	errFunded   = errors.New("this identity was already funded once")
	errTotalCap = errors.New("the demo funder has reached its total cap")
	errDayCap   = errors.New("the demo funder has reached today's cap; it resets at 00:00 UTC")
)

// Reserve records id as pending and saves the state, or refuses: already
// funded, total cap, daily cap. Nothing is broadcast before this returns.
func (l *Ledger) Reserve(id string, maxTotal, maxPerDay int) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.roll()
	if _, ok := l.st.Funded[id]; ok {
		return errFunded
	}
	if len(l.st.Funded) >= maxTotal {
		return errTotalCap
	}
	if l.st.Today >= maxPerDay {
		return errDayCap
	}
	l.st.Funded[id] = Funding{Status: "pending", At: l.now().UTC().Format(time.RFC3339)}
	l.st.Today++
	if err := l.saveLocked(); err != nil {
		delete(l.st.Funded, id)
		l.st.Today--
		return fmt.Errorf("saving the funder state: %v", err)
	}
	return nil
}

// Release undoes a reservation whose deposit certainly did not happen
// (refused in simulation or by the mempool, or a node error before
// anything was broadcast), so the identity may try again. The day's count
// is decremented only if the reservation was made today: one made before
// midnight UTC and released after it counted against the previous day, not
// against today's.
func (l *Ledger) Release(id string) error {
	return l.release(id, "pending")
}

func (l *Ledger) release(id string, status string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.roll()
	if f, ok := l.st.Funded[id]; ok && f.Status == status {
		delete(l.st.Funded, id)
		if f.day() == l.st.Day && l.st.Today > 0 {
			l.st.Today--
		}
	}
	return l.saveLocked()
}

// Finish records the outcome of a broadcast deposit.
func (l *Ledger) Finish(id, status, txHash string, height int64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.st.Funded[id]
	f.Status, f.TxHash, f.Height = status, txHash, height
	l.st.Funded[id] = f
	return l.saveLocked()
}

// Entries returns a copy of every entry.
func (l *Ledger) Entries() map[string]Funding {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[string]Funding, len(l.st.Funded))
	for k, v := range l.st.Funded {
		out[k] = v
	}
	return out
}

// Get returns id's entry.
func (l *Ledger) Get(id string) (Funding, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, ok := l.st.Funded[id]
	return f, ok
}

// Counts returns identities funded ever and today.
func (l *Ledger) Counts() (total, today int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.roll()
	return len(l.st.Funded), l.st.Today
}

func (l *Ledger) roll() {
	if d := l.now().UTC().Format(time.DateOnly); d != l.st.Day {
		l.st.Day, l.st.Today = d, 0
	}
}

func (l *Ledger) saveLocked() error {
	l.roll()
	data, _ := json.MarshalIndent(l.st, "", " ")
	return guard.WriteFileAtomic(l.path, data)
}

var reStandalone = regexp.MustCompile(`^pq1[0-9a-f]{64}$`)

// Server is the funder's HTTP API.
type Server struct {
	cfg     Config
	chain   Chain
	ledger  *Ledger
	limiter *guard.RateLimiter
	pow     *guard.PoW
	queue   *guard.Queue[string, gnochain.Result]
	log     *slog.Logger
}

func NewServer(cfg Config, chain Chain, l *Ledger, lim *guard.RateLimiter, p *guard.PoW, log *slog.Logger) *Server {
	s := &Server{cfg: cfg, chain: chain, ledger: l, limiter: lim, pow: p, log: log}
	send := std.NewCoins(std.NewCoin("ugnot", cfg.Amount))
	s.queue = guard.NewQueue(cfg.QueueSize, func(ctx context.Context, id string) (gnochain.Result, error) {
		return chain.Submit(ctx, gnochain.Call{Path: cfg.Vault, Func: "Deposit", Args: []string{id}, Send: send, GasWanted: cfg.GasWanted}, cfg.Simulate)
	})
	return s
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", s.health)
	mux.HandleFunc("POST /v1/challenge", s.challenge)
	mux.HandleFunc("POST /v1/fund", s.fund)
	return guard.CORS(s.cfg.AllowedOrigins, mux)
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	total, today := s.ledger.Counts()
	out := map[string]any{
		"funder": s.chain.Address(), "chainId": s.cfg.ChainID, "vault": s.cfg.Vault, "amountUgnot": s.cfg.Amount,
		"funded": total, "maxTotal": s.cfg.MaxTotal, "remaining": max(0, s.cfg.MaxTotal-total),
		"today": today, "maxPerDay": s.cfg.MaxPerDay, "remainingToday": max(0, s.cfg.MaxPerDay-today),
		"powBits": s.pow.Difficulty(), "queued": s.queue.Len(),
	}
	status := http.StatusOK
	if _, err := s.chain.Height(); err != nil {
		out["chainReachable"] = false
		status = http.StatusServiceUnavailable
	} else {
		out["chainReachable"] = true
		if b, err := s.chain.Balance(); err == nil {
			out["balanceUgnot"] = b
		}
	}
	writeJSON(w, status, out)
}

type challengeRequest struct {
	Action  string `json:"action"`
	Subject string `json:"subject"`
}

func (s *Server) challenge(w http.ResponseWriter, r *http.Request) {
	key := guard.ClientKey(guard.ClientIP(r, s.cfg.TrustedProxies))
	if ok, wait := s.limiter.AllowKey(key); !ok {
		tooMany(w, wait, "rate limit: too many requests, retry later")
		return
	}
	var req challengeRequest
	if err := decode(w, r, &req); err != nil || req.Action != "fund" || !reStandalone.MatchString(req.Subject) {
		writeErr(w, http.StatusBadRequest, `body must be {"action": "fund", "subject": "pq1<64 hex>"}`)
		return
	}
	if ok, wait := s.limiter.AllowGlobal(); !ok {
		s.limiter.RefundKey(key)
		tooMany(w, wait, "rate limit: the funder is busy, retry later")
		return
	}
	tok, exp := s.pow.Issue(guard.ActionFund, req.Subject)
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge": base64.StdEncoding.EncodeToString(tok), "difficulty": s.pow.Difficulty(), "expiresAt": exp.Unix(),
	})
}

type fundRequest struct {
	ID  string `json:"id"`
	PoW *struct {
		Challenge string `json:"challenge"`
		Nonce     string `json:"nonce"`
	} `json:"pow"`
}

// fund checks, in order: the client's own rate limit; shape; already
// funded; a global rate-limit token (so malformed or refused requests never
// spend it); the proof of work (checked, not spent); active in pqid; the
// caps (reserve, persisted); then the proof of work is spent and the
// deposit queued. A request refused for a cap or a full queue keeps its
// solved challenge, and one that fails before anything is broadcast gets it
// back once and releases its reservation.
func (s *Server) fund(w http.ResponseWriter, r *http.Request) {
	ip := guard.ClientIP(r, s.cfg.TrustedProxies)
	key := guard.ClientKey(ip)
	if ok, wait := s.limiter.AllowKey(key); !ok {
		tooMany(w, wait, "rate limit: too many requests, retry later")
		return
	}
	var req fundRequest
	if err := decode(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, `body must be {"id": "pq1...", "pow": {"challenge", "nonce"}}`)
		return
	}
	lg := s.log.With("ip", ip, "id", req.ID)
	if !reStandalone.MatchString(req.ID) {
		writeErr(w, http.StatusBadRequest, "id must be a standalone pqid ID: pq1 followed by 64 hex digits")
		return
	}
	if f, ok := s.ledger.Get(req.ID); ok {
		writeJSON(w, http.StatusConflict, map[string]any{"error": errFunded.Error(), "status": f.Status, "txHash": f.TxHash, "height": f.Height})
		return
	}
	if req.PoW == nil {
		writeErr(w, http.StatusPreconditionRequired, `a proof of work is required: POST /v1/challenge {"action": "fund", "subject": <id>}, solve it, send it as "pow"`)
		return
	}
	tok, err1 := base64.StdEncoding.DecodeString(req.PoW.Challenge)
	nonce, err2 := strconv.ParseUint(req.PoW.Nonce, 10, 64)
	if err1 != nil || err2 != nil {
		writeErr(w, http.StatusBadRequest, "pow.challenge must be base64 and pow.nonce a decimal uint64")
		return
	}
	if ok, wait := s.limiter.AllowGlobal(); !ok {
		s.limiter.RefundKey(key)
		tooMany(w, wait, "rate limit: the funder is busy, retry later")
		return
	}
	if err := s.pow.Check(guard.ActionFund, req.ID, tok, nonce); err != nil {
		lg.Info("fund refused", "reason", "proof of work", "error", err.Error())
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	raw, err := s.chain.QEval(s.cfg.PQID, "Status("+strconv.Quote(req.ID)+")")
	if err != nil {
		writeErr(w, http.StatusBadGateway, "could not read pqid.Status from the node")
		return
	}
	if st, err := gnochain.QEvalString(raw); err != nil || st != "active" {
		writeErr(w, http.StatusUnprocessableEntity, "not an active pqid identity; register it first")
		return
	}
	if err := s.ledger.Reserve(req.ID, s.cfg.MaxTotal, s.cfg.MaxPerDay); err != nil {
		status := http.StatusTooManyRequests
		switch {
		case errors.Is(err, errFunded):
			status = http.StatusConflict
		case !errors.Is(err, errTotalCap) && !errors.Is(err, errDayCap):
			status = http.StatusInternalServerError
		}
		lg.Info("fund refused", "reason", err.Error())
		writeErr(w, status, err.Error())
		return
	}
	if err := s.pow.Consume(tok); err != nil {
		_ = s.ledger.Release(req.ID)
		lg.Info("fund refused", "reason", "proof of work", "error", err.Error())
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	done, err := s.queue.Enqueue(r.Context(), req.ID)
	if err != nil {
		_ = s.ledger.Release(req.ID)
		s.pow.Release(tok)
		tooMany(w, 5*time.Second, "the funder's queue is full, retry shortly")
		return
	}
	finish := func(o guard.Outcome[gnochain.Result]) (int, any) {
		switch {
		case o.Err != nil && errors.Is(o.Err, gnochain.ErrNotBroadcast): // nothing was sent: retry is safe
			_ = s.ledger.Release(req.ID)
			s.pow.Release(tok)
			lg.Warn("deposit not broadcast", "error", o.Err.Error())
			return http.StatusBadGateway, map[string]any{"error": "chain error before broadcast; nothing was sent, retry shortly", "broadcast": false}
		case o.Err != nil: // unknown outcome: keep it counted
			_ = s.ledger.Finish(req.ID, "unknown", "", 0)
			lg.Error("deposit outcome unknown", "error", o.Err.Error())
			return http.StatusBadGateway, map[string]string{"error": "chain error; the deposit may still land, and this identity will not be funded again"}
		case !o.Res.Broadcast: // refused in simulation or by the mempool: nothing happened
			_ = s.ledger.Release(req.ID)
			s.pow.Release(tok)
			lg.Info("deposit refused", "error", o.Res.Error)
			return http.StatusUnprocessableEntity, map[string]any{"error": o.Res.Error, "broadcast": false}
		case o.Res.Error != "": // failed in its block: no coins moved, but keep it counted
			_ = s.ledger.Finish(req.ID, "unknown", o.Res.TxHash, o.Res.Height)
			lg.Warn("deposit failed in block", "error", o.Res.Error)
			return http.StatusUnprocessableEntity, map[string]any{"error": o.Res.Error, "broadcast": true, "height": o.Res.Height}
		}
		_ = s.ledger.Finish(req.ID, "funded", o.Res.TxHash, o.Res.Height)
		lg.Info("funded", "amount", s.cfg.Amount, "txHash", o.Res.TxHash, "height", o.Res.Height, "gasUsed", o.Res.GasUsed)
		return http.StatusOK, map[string]any{"amountUgnot": s.cfg.Amount, "txHash": o.Res.TxHash, "height": o.Res.Height, "gasUsed": o.Res.GasUsed}
	}
	timer := time.NewTimer(s.cfg.RequestTimeout)
	defer timer.Stop()
	select {
	case o := <-done:
		status, body := finish(o)
		writeJSON(w, status, body)
	case <-timer.C:
		go finish(<-done)
		writeErr(w, http.StatusGatewayTimeout, "timed out waiting for the chain; the deposit may still land")
	}
}

func decode(w http.ResponseWriter, r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func tooMany(w http.ResponseWriter, wait time.Duration, msg string) {
	secs := max(1, int(math.Ceil(wait.Seconds())))
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": msg, "retryAfterSeconds": secs})
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("funder stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	fs := flag.NewFlagSet("funder", flag.ContinueOnError)
	reconcile := fs.Bool("reconcile", false, "settle deposits with an unknown outcome from the vault balance on chain, then exit (stop the funder first; needs no key)")
	releaseEmpty := fs.Bool("release-empty", false, "with -reconcile: also release unknown entries whose vault balance is 0 (may fund an identity twice if it withdrew everything)")
	minAge := fs.Duration("min-age", 10*time.Minute, "with -reconcile: leave entries reserved more recently than this")
	if err := fs.Parse(os.Args[1:]); err != nil {
		return err
	}
	ks := gnochain.LoadKeySource("FUNDER", os.Getenv, os.Unsetenv)
	cfg, err := LoadConfig(os.Getenv)
	if err != nil {
		return err
	}
	now := time.Now
	lock, err := lockState(cfg.StateFile)
	if err != nil {
		return err
	}
	defer lock.Close()
	if *reconcile {
		ks = gnochain.KeySource{}
		ledger, err := OpenLedger(cfg.StateFile, now)
		if err != nil {
			return err
		}
		rd, err := gnochain.NewReader(cfg.RPCURL)
		if err != nil {
			return err
		}
		return Reconcile(ledger, rd, cfg.Vault, *minAge, *releaseEmpty, now, os.Stdout)
	}
	chain, err := gnochain.New(cfg.RPCURL, cfg.ChainID, cfg.GasFee, cfg.MaxDeposit, ks)
	ks = gnochain.KeySource{}
	if err != nil {
		return err
	}
	ledger, err := OpenLedger(cfg.StateFile, now)
	if err != nil {
		return err
	}
	pow, err := guard.NewPoW(now, cfg.PoWBits, cfg.PoWTTL, cfg.PoWMaxOutstanding)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s := NewServer(cfg, chain, ledger, guard.NewRateLimiter(now, cfg.IPPerMin, cfg.IPBurst, cfg.GlobalPerMin, cfg.GlobalBurst).SetMaxKeys(cfg.MaxClients), pow, log)
	go s.queue.Run(ctx)
	hs := &http.Server{
		Addr: cfg.Listen, Handler: s.Handler(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: cfg.RequestTimeout + 15*time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	total, today := ledger.Counts()
	log.Info("funder starting", "listen", cfg.Listen, "rpc", cfg.RPCURL, "chainId", cfg.ChainID, "funder", chain.Address(),
		"vault", cfg.Vault, "amount", cfg.Amount, "maxTotal", cfg.MaxTotal, "maxPerDay", cfg.MaxPerDay,
		"fundedSoFar", total, "today", today, "powBits", cfg.PoWBits, "origins", cfg.AllowedOrigins, "stateFile", cfg.StateFile)
	errc := make(chan error, 1)
	go func() { errc <- hs.ListenAndServe() }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return hs.Shutdown(sctx)
}
