package main

import (
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gnolang/gno/tm2/pkg/std"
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
	limiter   *RateLimiter
	budget    *Budget
	queue     *Queue
	info      ChainInfo
	log       *slog.Logger
	now       Clock
	maxUgnot  int64 // worst-case ugnot of one call: fee + storage deposit cap

	healthMu  sync.Mutex
	healthAt  time.Time
	healthVal map[string]any
}

func NewServer(cfg Config, entries []Entry, v *Validator, l *RateLimiter, b *Budget, q *Queue, info ChainInfo, log *slog.Logger, now Clock) *Server {
	s := &Server{cfg: cfg, entries: entries, validator: v, limiter: l, budget: b, queue: q, info: info, log: log, now: now}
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
	mux.HandleFunc("GET /v1/health", s.health)
	mux.HandleFunc("GET /v1/config", s.config)
	return s.cors(mux)
}

// cors allows only the configured origins and answers preflights itself,
// before any rate limiting.
func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		origin := r.Header.Get("Origin")
		allowed := origin != "" && slices.Contains(s.cfg.AllowedOrigins, origin)
		if allowed {
			h := w.Header()
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			h.Set("Access-Control-Allow-Headers", "Content-Type")
			h.Set("Access-Control-Expose-Headers", "Retry-After")
			h.Set("Access-Control-Max-Age", "600")
		}
		if r.Method == http.MethodOptions {
			if allowed {
				w.WriteHeader(http.StatusNoContent)
			} else {
				w.WriteHeader(http.StatusForbidden)
			}
			return
		}
		next.ServeHTTP(w, r)
	})
}

type relayRequest struct {
	Realm string   `json:"realm"`
	Func  string   `json:"func"`
	Args  []string `json:"args"`
}

func (s *Server) relay(w http.ResponseWriter, r *http.Request) {
	start := s.now()
	ip := s.clientIP(r)
	lg := s.log.With("ip", ip)

	if ok, wait := s.limiter.Allow(ip); !ok {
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
		writeErr(w, http.StatusBadRequest, "body must be {\"realm\", \"func\", \"args\": [strings]}: "+err.Error())
		return
	}
	lg = lg.With("realm", req.Realm, "func", req.Func, "nargs", len(req.Args))
	c, err := s.validator.Check(req.Realm, req.Func, req.Args)
	if err != nil {
		var ve *ValidationError
		status := http.StatusBadRequest
		if errors.As(err, &ve) {
			status = ve.Status
		}
		lg.Info("relay refused", "reason", "validation", "error", err.Error())
		writeErr(w, status, err.Error())
		return
	}
	lg = lg.With("id", c.ID, "argBytes", c.ArgSizes, "gasWanted", c.GasWanted)

	if ok, wait := s.budget.Reserve(c.GasWanted, s.maxUgnot); !ok {
		lg.Warn("relay refused", "reason", "daily budget")
		tooMany(w, wait, "the relayer's daily gas budget is spent; it resets at 00:00 UTC")
		return
	}
	done, err := s.queue.Enqueue(r.Context(), c)
	if err != nil {
		s.budget.Settle(c.GasWanted, s.maxUgnot, 0, 0)
		lg.Warn("relay refused", "reason", "queue full")
		tooMany(w, 5*time.Second, "the relay queue is full, retry shortly")
		return
	}

	finish := func(jr jobResult) {
		gas, ugnot := jr.res.GasUsed, jr.res.UgnotSpent
		if !jr.res.Broadcast { // refused in simulation or by the mempool: nothing paid
			gas, ugnot = 0, 0
		}
		if jr.err != nil { // unknown outcome: charge the whole reservation
			gas, ugnot = c.GasWanted, s.maxUgnot
		}
		s.budget.Settle(c.GasWanted, s.maxUgnot, gas, ugnot)
		attrs := []any{"ms", s.now().Sub(start).Milliseconds(), "broadcast", jr.res.Broadcast,
			"gasUsed", jr.res.GasUsed, "ugnotSpent", jr.res.UgnotSpent, "txHash", jr.res.TxHash, "height", jr.res.Height}
		switch {
		case jr.err != nil:
			lg.Error("relay failed", append(attrs, "error", jr.err.Error())...)
		case jr.res.Error != "":
			lg.Info("relay call failed on chain", append(attrs, "error", jr.res.Error)...)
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
		case jr.err != nil:
			writeErr(w, http.StatusBadGateway, "chain error: "+jr.err.Error())
		case jr.res.Error != "":
			writeJSON(w, http.StatusUnprocessableEntity, jr.res)
		default:
			writeJSON(w, http.StatusOK, jr.res)
		}
	case <-timer.C:
		go func() { finish(<-done) }()
		writeErr(w, http.StatusGatewayTimeout, "timed out waiting for the chain; the call may still be included, check the realm before retrying")
	}
}

// clientIP is the TCP peer, or with TrustProxy the last X-Forwarded-For
// entry (the one the trusted proxy appended).
func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if ip := strings.TrimSpace(parts[len(parts)-1]); ip != "" {
				return ip
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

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
