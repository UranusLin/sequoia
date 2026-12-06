package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/gnolang/gno/tm2/pkg/std"

	"sequoia/relayer/internal/gnochain"
	"sequoia/relayer/internal/guard"
)

// ChainInfo is the read-only side of the chain, for /v1/health.
type ChainInfo interface {
	Address() string
	Balance() (int64, error)
	Height() (int64, error)
}

// Server is the relayer's HTTP API.
type Server struct {
	cfg       Config
	entries   []Entry
	validator *Validator
	limiter   *guard.RateLimiter
	budget    *guard.Budget
	pow       *guard.PoW
	queue     *Queue
	info      ChainInfo
	log       *slog.Logger
	now       guard.Clock
	maxUgnot  int64 // worst-case ugnot of one call: fee + storage deposit cap

	healthMu  sync.Mutex
	healthAt  time.Time
	healthVal map[string]any
}

func NewServer(cfg Config, entries []Entry, v *Validator, l *guard.RateLimiter, b *guard.Budget, p *guard.PoW, q *Queue, info ChainInfo, log *slog.Logger, now guard.Clock) *Server {
	s := &Server{cfg: cfg, entries: entries, validator: v, limiter: l, budget: b, pow: p, queue: q, info: info, log: log, now: now}
	if fee, err := std.ParseCoin(cfg.GasFee); err == nil {
		s.maxUgnot += fee.Amount
	}
	if dep, err := std.ParseCoins(cfg.MaxDeposit); err == nil {
		s.maxUgnot += dep.AmountOf("ugnot")
	}
	return s
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/relay", s.relay)
	mux.HandleFunc("POST /v1/challenge", s.challenge)
	mux.HandleFunc("GET /v1/health", s.health)
	mux.HandleFunc("GET /v1/config", s.config)
	return guard.CORS(s.cfg.AllowedOrigins, mux)
}

type relayRequest struct {
	Realm string       `json:"realm"`
	Func  string       `json:"func"`
	Args  []string     `json:"args"`
	PoW   *powSolution `json:"pow,omitempty"` // required for calls marked pow (Register)
}

// powSolution answers a challenge from POST /v1/challenge.
type powSolution struct {
	Challenge string `json:"challenge"` // base64, as issued
	Nonce     string `json:"nonce"`     // decimal uint64
}

type challengeRequest struct {
	Action  string `json:"action"`  // "register"
	Subject string `json:"subject"` // the base64 public key to be registered
}

// challenge issues a proof-of-work challenge for registering one public
// key. It is rate-limited like a relay request.
func (s *Server) challenge(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	key := guard.ClientKey(ip)
	if ok, wait := s.limiter.AllowKey(key); !ok {
		s.log.Info("challenge refused", "ip", ip, "reason", "rate limit")
		tooMany(w, wait, "rate limit: too many requests, retry later")
		return
	}
	var req challengeRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.Action != "register" {
		writeErr(w, http.StatusBadRequest, `body must be {"action": "register", "subject": "<base64 public key>"}`)
		return
	}
	if err := checkB64(req.Subject, pkSize); err != nil {
		writeErr(w, http.StatusBadRequest, "subject: "+err.Error())
		return
	}
	// Only a well-formed request spends a global token.
	if ok, wait := s.limiter.AllowGlobal(); !ok {
		s.limiter.RefundKey(key)
		s.log.Info("challenge refused", "ip", ip, "reason", "global rate limit")
		tooMany(w, wait, "rate limit: the relayer is busy, retry later")
		return
	}
	tok, exp := s.pow.Issue(guard.ActionRegister, req.Subject)
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge":  base64.StdEncoding.EncodeToString(tok),
		"difficulty": s.pow.Difficulty(),
		"expiresAt":  exp.Unix(),
		"algorithm":  "find a nonce (uint64) such that SHA-256(challenge bytes || nonce as 8 bytes big-endian) starts with difficulty zero bits; send {challenge, nonce as a decimal string} as \"pow\" with the call",
	})
}

// checkPoW checks the proof of work of a call that needs one, without
// spending it, and returns the token to spend (nil for a call without one).
func (s *Server) checkPoW(c *Checked, sol *powSolution) ([]byte, error) {
	if !c.PoW {
		return nil, nil
	}
	if sol == nil {
		return nil, &ValidationError{Status: http.StatusPreconditionRequired, Msg: c.Func + " needs a proof of work: POST /v1/challenge {\"action\": \"register\", \"subject\": <public key>}, solve it, and send it as \"pow\""}
	}
	tok, err := base64.StdEncoding.DecodeString(sol.Challenge)
	if err != nil {
		return nil, &ValidationError{Status: http.StatusBadRequest, Msg: "pow.challenge is not base64"}
	}
	n, err := strconv.ParseUint(sol.Nonce, 10, 64)
	if err != nil {
		return nil, &ValidationError{Status: http.StatusBadRequest, Msg: "pow.nonce must be a decimal uint64"}
	}
	if err := s.pow.Check(guard.ActionRegister, c.Subject, tok, n); err != nil {
		return nil, &ValidationError{Status: http.StatusForbidden, Msg: err.Error()}
	}
	return tok, nil
}

// relay checks, in order: the client's own rate limit; body size, JSON
// shape, allowlist and arguments; then a global rate-limit token, so that
// refused or malformed requests never spend the global bucket; the proof of
// work (checked, not yet spent); the daily budget (reserved); then the proof
// of work is spent and the call queued. A request refused for budget or
// queue reasons keeps its solved challenge, and one that fails before
// anything is broadcast gets it back once (guard.PoW.Release).
func (s *Server) relay(w http.ResponseWriter, r *http.Request) {
	start := s.now()
	ip := s.clientIP(r)
	key := guard.ClientKey(ip)
	lg := s.log.With("ip", ip)

	if ok, wait := s.limiter.AllowKey(key); !ok {
		lg.Info("relay refused", "reason", "rate limit")
		tooMany(w, wait, "rate limit: too many requests, retry later")
		return
	}
	if r.ContentLength > s.cfg.MaxBodyBytes {
		lg.Info("relay refused", "reason", "body too large", "bytes", r.ContentLength)
		writeErr(w, http.StatusRequestEntityTooLarge, "request body larger than "+strconv.FormatInt(s.cfg.MaxBodyBytes, 10)+" bytes")
		return
	}
	var req relayRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			lg.Info("relay refused", "reason", "body too large")
			writeErr(w, http.StatusRequestEntityTooLarge, "request body larger than "+strconv.FormatInt(s.cfg.MaxBodyBytes, 10)+" bytes")
			return
		}
		lg.Info("relay refused", "reason", "bad json")
		writeErr(w, http.StatusBadRequest, "body must be {\"realm\", \"func\", \"args\": [strings]}: "+clipN(err.Error(), 200))
		return
	}
	c, err := s.validator.Check(req.Realm, req.Func, req.Args)
	if err != nil {
		var ve *ValidationError
		status := http.StatusBadRequest
		if errors.As(err, &ve) {
			status = ve.Status
		}
		lg.Info("relay refused", "reason", "validation", "nargs", len(req.Args), "error", err.Error())
		writeErr(w, status, err.Error())
		return
	}
	lg = lg.With("realm", c.Path, "func", c.Func, "id", c.ID, "argBytes", c.ArgSizes, "gasWanted", c.GasWanted)
	if ok, wait := s.limiter.AllowGlobal(); !ok {
		s.limiter.RefundKey(key)
		lg.Info("relay refused", "reason", "global rate limit")
		tooMany(w, wait, "rate limit: the relayer is busy, retry later")
		return
	}

	// The proof of work is checked before any budget is held or any node
	// work (simulation) is done, and spent only once the budget is held.
	tok, err := s.checkPoW(c, req.PoW)
	if err != nil {
		lg.Info("relay refused", "reason", "proof of work", "error", err.Error())
		writeErr(w, err.(*ValidationError).Status, err.Error())
		return
	}
	if ok, wait := s.budget.Reserve(c.Class, c.GasWanted, s.maxUgnot); !ok {
		lg.Warn("relay refused", "reason", "daily budget", "class", c.Class)
		msg := "the relayer's daily gas budget is spent; it resets at 00:00 UTC"
		if c.Class != "" {
			msg = "the relayer's daily budget for " + c.Func + " (or in total) is spent; it resets at 00:00 UTC"
		}
		tooMany(w, wait, msg)
		return
	}
	if tok != nil {
		if err := s.pow.Consume(tok); err != nil {
			s.budget.Settle(c.Class, c.GasWanted, s.maxUgnot, 0, 0)
			lg.Info("relay refused", "reason", "proof of work", "error", err.Error())
			writeErr(w, http.StatusForbidden, err.Error())
			return
		}
	}
	done, err := s.queue.Enqueue(r.Context(), c)
	if err != nil {
		s.budget.Settle(c.Class, c.GasWanted, s.maxUgnot, 0, 0)
		if tok != nil {
			s.pow.Release(tok)
		}
		lg.Warn("relay refused", "reason", "queue full")
		tooMany(w, 5*time.Second, "the relay queue is full, retry shortly")
		return
	}

	finish := func(jr jobResult) {
		gas, ugnot := jr.Res.GasUsed, jr.Res.UgnotSpent
		notSent := jr.Err != nil && errors.Is(jr.Err, gnochain.ErrNotBroadcast)
		switch {
		case notSent, jr.Err == nil && !jr.Res.Broadcast: // never reached a block: nothing paid
			gas, ugnot = 0, 0
		case jr.Err != nil: // unknown outcome: charge the whole reservation
			gas, ugnot = c.GasWanted, s.maxUgnot
		}
		s.budget.Settle(c.Class, c.GasWanted, s.maxUgnot, gas, ugnot)
		if tok != nil && (notSent || (jr.Err == nil && !jr.Res.Broadcast)) {
			s.pow.Release(tok) // nothing was broadcast: the solution may be sent once more
		}
		attrs := []any{"ms", s.now().Sub(start).Milliseconds(), "broadcast", jr.Res.Broadcast,
			"gasUsed", jr.Res.GasUsed, "ugnotSpent", jr.Res.UgnotSpent, "txHash", jr.Res.TxHash, "height", jr.Res.Height}
		switch {
		case jr.Err != nil:
			lg.Error("relay failed", append(attrs, "error", jr.Err.Error(), "notBroadcast", notSent)...)
		case jr.Res.Error != "":
			lg.Info("relay call failed on chain", append(attrs, "error", jr.Res.Error)...)
		default:
			lg.Info("relayed", attrs...)
		}
	}

	timer := time.NewTimer(s.cfg.RequestTimeout)
	defer timer.Stop()
	select {
	case jr := <-done:
		finish(jr)
		switch {
		case jr.Err != nil && errors.Is(jr.Err, gnochain.ErrNotBroadcast):
			writeErr(w, http.StatusBadGateway, "chain error before broadcast (nothing was sent; retry): "+jr.Err.Error())
		case jr.Err != nil:
			writeErr(w, http.StatusBadGateway, "chain error: "+jr.Err.Error())
		case jr.Res.Error != "":
			writeJSON(w, http.StatusUnprocessableEntity, jr.Res)
		default:
			writeJSON(w, http.StatusOK, jr.Res)
		}
	case <-timer.C:
		go func() { finish(<-done) }()
		writeErr(w, http.StatusGatewayTimeout, "timed out waiting for the chain; the call may still be included, check the realm before retrying")
	}
}

func (s *Server) clientIP(r *http.Request) string { return guard.ClientIP(r, s.cfg.TrustedProxies) }

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	if s.healthVal == nil || s.now().Sub(s.healthAt) > 5*time.Second {
		v := map[string]any{"relayer": s.info.Address(), "chainId": s.cfg.ChainID}
		h, herr := s.info.Height()
		v["chainReachable"] = herr == nil
		if herr == nil {
			v["height"] = h
			if bal, err := s.info.Balance(); err == nil {
				v["balanceUgnot"] = bal
			}
		}
		s.healthVal, s.healthAt = v, s.now()
	}
	out := map[string]any{}
	for k, v := range s.healthVal {
		out[k] = v
	}
	out["budget"] = s.budget.Status()
	out["queued"] = s.queue.Len()
	status := http.StatusOK
	if out["chainReachable"] != true {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, out)
}

// publicConfig is everything /v1/config shows; it is built field by field
// so nothing secret can end up in it.
type publicConfig struct {
	ChainID      string            `json:"chainId"`
	RPCURL       string            `json:"rpcUrl"`
	Relayer      string            `json:"relayer"`
	Realms       map[string]string `json:"realms"`
	Allowlist    []PublicEntry     `json:"allowlist"`
	Simulate     bool              `json:"simulate"`
	Allow128f    bool              `json:"allow128f"`
	GasFee       string            `json:"gasFee"`
	MaxDeposit   string            `json:"maxDeposit"`
	MaxBodyBytes int64             `json:"maxBodyBytes"`
	Limits       map[string]any    `json:"limits"`
}

func (s *Server) config(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, publicConfig{
		ChainID: s.cfg.ChainID, RPCURL: s.cfg.RPCURL, Relayer: s.info.Address(), Realms: s.cfg.Realms,
		Allowlist: publicAllowlist(s.entries, s.cfg.Realms), Simulate: s.cfg.Simulate, Allow128f: s.cfg.Allow128f,
		GasFee: s.cfg.GasFee, MaxDeposit: s.cfg.MaxDeposit, MaxBodyBytes: s.cfg.MaxBodyBytes,
		Limits: map[string]any{
			"perIpPerMinute": s.cfg.IPPerMin, "perIpBurst": s.cfg.IPBurst,
			"globalPerMinute": s.cfg.GlobalPerMin, "globalBurst": s.cfg.GlobalBurst,
			"dailyGas": s.cfg.DailyGas, "dailyUgnot": s.cfg.DailyUgnot, "queueSize": s.cfg.QueueSize,
			"dailyGasRegister": s.cfg.DailyGasRegister, "dailyUgnotRegister": s.cfg.DailyUgnotRegister,
			"powBits": s.pow.Difficulty(), "powLifetimeSeconds": int(s.pow.Lifetime().Seconds()),
		},
	})
}

func tooMany(w http.ResponseWriter, wait time.Duration, msg string) {
	secs := int(math.Ceil(wait.Seconds()))
	if secs < 1 {
		secs = 1
	}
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
