package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Config is everything the relayer reads from its environment, except the
// key (see KeySource), which is read once and never stored here.
type Config struct {
	Listen         string
	RPCURL         string
	ChainID        string
	Namespace      string
	Realms         map[string]string // short name -> realm path
	AllowlistFile  string
	GasFee         string
	MaxDeposit     string
	Simulate       bool
	Allow128f      bool
	AllowedOrigins []string
	TrustProxy     bool
	MaxBodyBytes   int64
	IPPerMin       float64
	IPBurst        int
	GlobalPerMin   float64
	GlobalBurst    int
	DailyGas       int64
	DailyUgnot     int64
	QueueSize      int
	RequestTimeout time.Duration
}

var realmNames = []string{"pqid", "pqboard", "pqnotary", "pqvault", "pqcouncil"}

// LoadConfig reads RELAYER_* variables. Defaults suit a local gnodev.
func LoadConfig(getenv func(string) string) (Config, error) {
	e := env{get: getenv}
	c := Config{
		Listen:         e.str("RELAYER_LISTEN", "127.0.0.1:8090"),
		RPCURL:         e.str("RELAYER_RPC_URL", "http://127.0.0.1:26657"),
		ChainID:        e.str("RELAYER_CHAIN_ID", "dev"),
		AllowlistFile:  e.str("RELAYER_ALLOWLIST_FILE", ""),
		GasFee:         e.str("RELAYER_GAS_FEE", "1000000ugnot"),
		MaxDeposit:     e.str("RELAYER_MAX_DEPOSIT", "2000000ugnot"),
		Simulate:       e.boolean("RELAYER_SIMULATE", true),
		Allow128f:      e.boolean("RELAYER_ALLOW_128F", false),
		AllowedOrigins: e.list("RELAYER_ALLOWED_ORIGINS", "http://localhost:5173,http://localhost:3000"),
		TrustProxy:     e.boolean("RELAYER_TRUST_PROXY", false),
		MaxBodyBytes:   e.int64("RELAYER_MAX_BODY_BYTES", 64<<10),
		IPPerMin:       e.float("RELAYER_IP_PER_MIN", 6),
		IPBurst:        int(e.int64("RELAYER_IP_BURST", 3)),
		GlobalPerMin:   e.float("RELAYER_GLOBAL_PER_MIN", 30),
		GlobalBurst:    int(e.int64("RELAYER_GLOBAL_BURST", 10)),
		DailyGas:       e.int64("RELAYER_DAILY_GAS", 10_000_000_000),
		DailyUgnot:     e.int64("RELAYER_DAILY_UGNOT", 300_000_000),
		QueueSize:      int(e.int64("RELAYER_QUEUE_SIZE", 8)),
		RequestTimeout: time.Duration(e.int64("RELAYER_REQUEST_TIMEOUT_SEC", 120)) * time.Second,
		Realms:         map[string]string{},
	}
	c.Namespace = e.str("RELAYER_NAMESPACE", "slhgno")
	for _, n := range realmNames {
		c.AddRealm(n, getenv)
	}
	if e.err != nil {
		return c, e.err
	}
	for _, o := range c.AllowedOrigins {
		if o == "*" {
			return c, fmt.Errorf("RELAYER_ALLOWED_ORIGINS: list origins explicitly, \"*\" is not accepted")
		}
	}
	if c.QueueSize < 1 || c.MaxBodyBytes < 1024 || c.IPBurst < 1 || c.GlobalBurst < 1 {
		return c, fmt.Errorf("queue size, burst sizes and body limit must be positive (body at least 1024)")
	}
	return c, nil
}

// AddRealm sets the path of the realm called name: RELAYER_REALM_<NAME>, or
// gno.land/r/<namespace>/<name>. An allowlist file may name realms beyond
// the five built in; they get their paths here.
func (c *Config) AddRealm(name string, getenv func(string) string) {
	if _, ok := c.Realms[name]; ok {
		return
	}
	p := strings.TrimSpace(getenv("RELAYER_REALM_" + strings.ToUpper(name)))
	if p == "" {
		p = "gno.land/r/" + c.Namespace + "/" + name
	}
	c.Realms[name] = p
}

// LoadKeySource reads the key variables and removes them from the process
// environment, so nothing started later, and no dump of the environment,
// sees them.
func LoadKeySource(getenv func(string) string, unset func(string) error) KeySource {
	ks := KeySource{
		Mnemonic:    strings.TrimSpace(getenv("RELAYER_MNEMONIC")),
		KeybaseDir:  getenv("RELAYER_KEYBASE_DIR"),
		KeyName:     getenv("RELAYER_KEY_NAME"),
		KeyPassword: getenv("RELAYER_KEY_PASSWORD"),
	}
	for _, k := range []string{"RELAYER_MNEMONIC", "RELAYER_KEY_PASSWORD"} {
		_ = unset(k)
	}
	return ks
}

type env struct {
	get func(string) string
	err error
}

func (e *env) str(k, def string) string {
	if v := strings.TrimSpace(e.get(k)); v != "" {
		return v
	}
	return def
}

func (e *env) list(k, def string) []string {
	var out []string
	for _, s := range strings.Split(e.str(k, def), ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (e *env) int64(k string, def int64) int64 {
	v := e.str(k, "")
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(strings.ReplaceAll(v, "_", ""), 10, 64)
	if err != nil || n < 0 {
		e.fail(k, v)
		return def
	}
	return n
}

func (e *env) float(k string, def float64) float64 {
	v := e.str(k, "")
	if v == "" {
		return def
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f < 0 {
		e.fail(k, v)
		return def
	}
	return f
}

func (e *env) boolean(k string, def bool) bool {
	v := e.str(k, "")
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		e.fail(k, v)
		return def
	}
	return b
}

func (e *env) fail(k, v string) {
	if e.err == nil {
		e.err = fmt.Errorf("%s: invalid value %q", k, v)
	}
}
