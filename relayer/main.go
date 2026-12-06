// Command relayer submits pre-signed Sequoia calls to a Gno.land chain and
// pays their gas. It forwards only allowlisted realm functions whose
// arguments carry the user's own SLH-DSA signature, so it can delay or
// refuse a call but never make one the user did not sign.
//
// Configuration is by RELAYER_* environment variables; see .env.example and
// docs/relayer.md.
package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"sequoia/relayer/internal/gnochain"
	"sequoia/relayer/internal/guard"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("relayer stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	ks := gnochain.LoadKeySource("RELAYER", os.Getenv, os.Unsetenv)
	cfg, err := LoadConfig(os.Getenv)
	if err != nil {
		return err
	}
	entries := DefaultAllowlist()
	if cfg.AllowlistFile != "" {
		if entries, err = LoadAllowlist(cfg.AllowlistFile); err != nil {
			return err
		}
		for _, e := range entries {
			cfg.AddRealm(e.Realm, os.Getenv)
		}
	}
	v, err := NewValidator(entries, cfg.Realms, cfg.Allow128f)
	if err != nil {
		return err
	}
	gc, err := gnochain.New(cfg.RPCURL, cfg.ChainID, cfg.GasFee, cfg.MaxDeposit, ks)
	ks = gnochain.KeySource{} // drop our copy of the secret
	if err != nil {
		return err
	}
	chain := gnoChain{gc}

	now := time.Now
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	q := NewQueue(chain, cfg.QueueSize, cfg.Simulate)
	go q.Run(ctx)

	budget := guard.NewBudget(now, cfg.DailyGas, cfg.DailyUgnot)
	budget.SetClassLimit("register", cfg.DailyGasRegister, cfg.DailyUgnotRegister)
	if cfg.StateFile != "" {
		if err := budget.Persist(cfg.StateFile, func(err error) { log.Error("saving the budget state", "error", err.Error()) }); err != nil {
			return err
		}
	}
	pow, err := guard.NewPoW(now, cfg.PoWDifficulty, cfg.PoWTTL, cfg.PoWMaxOutstanding)
	if err != nil {
		return err
	}
	srv := NewServer(cfg, entries, v,
		guard.NewRateLimiter(now, cfg.IPPerMin, cfg.IPBurst, cfg.GlobalPerMin, cfg.GlobalBurst).SetMaxKeys(cfg.MaxClients),
		budget, pow, q, chain, log, now)
	hs := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      cfg.RequestTimeout + 15*time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	log.Info("relayer starting", "listen", cfg.Listen, "rpc", cfg.RPCURL, "chainId", cfg.ChainID,
		"relayer", chain.Address(), "realms", cfg.Realms, "simulate", cfg.Simulate, "origins", cfg.AllowedOrigins,
		"powBits", cfg.PoWDifficulty, "powLifetimeSec", int(cfg.PoWTTL.Seconds()), "stateFile", cfg.StateFile,
		"trustedProxies", len(cfg.TrustedProxies), "maxTrackedClients", cfg.MaxClients)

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
