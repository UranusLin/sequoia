package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"unicode/utf8"
)

// SLH-DSA sizes (FIPS 205). Public keys are 32 bytes in both parameter sets.
const (
	param128s   = "SLH-DSA-SHA2-128s"
	param128f   = "SLH-DSA-SHA2-128f"
	pkSize      = 32
	sigSize128  = 7856  // SLH-DSA-SHA2-128s
	sigSize128f = 17088 // SLH-DSA-SHA2-128f
)

// Argument types the relayer understands. Every argument arrives as a JSON
// string and is passed to the realm unchanged once it has been checked.
const (
	argParam   = "param"   // parameter set name
	argPubKey  = "pubkey"  // base64, 32 bytes
	argSig     = "sig"     // base64, one SLH-DSA signature
	argID      = "id"      // pqid identity: pq1<64 hex> or a g1 address
	argAddress = "address" // g1 bech32 address
	argInt     = "int"     // canonical non-negative decimal int64
	argHash    = "hash"    // 64 lower-case hex digits
	argText    = "text"    // UTF-8, no control characters, Min..Max bytes
)

// ArgSpec describes one argument of an allowlisted function.
type ArgSpec struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Min  int    `json:"min,omitempty"` // text only
	Max  int    `json:"max,omitempty"` // text only: max bytes
}

// Entry is one allowlisted (realm, function).
type Entry struct {
	Realm     string    `json:"realm"` // short name, mapped to a path by config
	Func      string    `json:"func"`
	GasWanted int64     `json:"gasWanted"`
	Args      []ArgSpec `json:"args"`
	// PoW: the call needs a proof of work bound to its public-key argument
	// (a free, permissionless call such as Register).
	PoW bool `json:"pow,omitempty"`
	// Class names a share of the daily budget ("register"), or "".
	Class string `json:"class,omitempty"`
}

// DefaultAllowlist lists the signed calls of the Sequoia realms, with the
// signatures from r/pqid, r/pqboard, r/pqnotary, r/pqvault and r/pqcouncil.
// Gas caps cover one (Rotate: two) SLH-DSA-SHA2-128s verification with
// margin; measured on gnodev at commit 2709afd: Register 49-51 M, Rotate
// 94-95 M, the others 52-59 M.
func DefaultAllowlist() []Entry {
	id := ArgSpec{Name: "id", Type: argID}
	dl := ArgSpec{Name: "deadline", Type: argInt}
	sig := ArgSpec{Name: "sig", Type: argSig}
	return []Entry{
		{Realm: "pqid", Func: "Register", GasWanted: 80_000_000, PoW: true, Class: "register", Args: []ArgSpec{
			{Name: "paramSet", Type: argParam}, {Name: "pk", Type: argPubKey}, dl, sig}},
		{Realm: "pqid", Func: "Rotate", GasWanted: 150_000_000, Args: []ArgSpec{
			id, {Name: "newParamSet", Type: argParam}, {Name: "newPk", Type: argPubKey}, dl, sig,
			{Name: "newSig", Type: argSig}}},
		{Realm: "pqid", Func: "Revoke", GasWanted: 80_000_000, Args: []ArgSpec{id, dl, sig}},
		{Realm: "pqboard", Func: "Post", GasWanted: 90_000_000, Args: []ArgSpec{
			id, {Name: "text", Type: argText, Min: 1, Max: 280}, dl, sig}},
		{Realm: "pqnotary", Func: "Attest", GasWanted: 90_000_000, Args: []ArgSpec{
			id, {Name: "docHash", Type: argHash}, {Name: "note", Type: argText, Max: 140}, dl, sig}},
		{Realm: "pqvault", Func: "Withdraw", GasWanted: 90_000_000, Args: []ArgSpec{
			id, {Name: "to", Type: argAddress}, {Name: "amount", Type: argInt}, dl, sig}},
		{Realm: "pqcouncil", Func: "Propose", GasWanted: 90_000_000, Args: []ArgSpec{
			{Name: "council", Type: argInt}, id, {Name: "text", Type: argText, Min: 1, Max: 280}, dl, sig}},
		{Realm: "pqcouncil", Func: "Approve", GasWanted: 90_000_000, Args: []ArgSpec{
			{Name: "council", Type: argInt}, {Name: "proposal", Type: argInt}, id, dl, sig}},
	}
}

// LoadAllowlist reads a JSON array of entries, replacing the default list.
func LoadAllowlist(path string) ([]Entry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var es []Entry
	if err := json.Unmarshal(b, &es); err != nil {
		return nil, fmt.Errorf("allowlist %s: %v", path, err)
	}
	for _, e := range es {
		if !reRealmName.MatchString(e.Realm) {
			return nil, fmt.Errorf("allowlist %s: realm name %q must match %s", path, clip(e.Realm), reRealmName)
		}
	}
	for _, e := range es {
		if e.Realm == "" || e.Func == "" || e.GasWanted <= 0 {
			return nil, fmt.Errorf("allowlist %s: entry %s.%s needs realm, func and a positive gasWanted", path, e.Realm, e.Func)
		}
		hasKey := false
		for _, a := range e.Args {
			if !knownType(a.Type) {
				return nil, fmt.Errorf("allowlist %s: %s.%s: unknown argument type %q", path, e.Realm, e.Func, a.Type)
			}
			hasKey = hasKey || a.Type == argPubKey
		}
		if e.PoW && !hasKey {
			return nil, fmt.Errorf("allowlist %s: %s.%s: a proof of work is bound to a pubkey argument, and it has none", path, e.Realm, e.Func)
		}
	}
	return es, nil
}

// clip shortens a client-supplied string for logs and error messages.
func clip(s string) string {
	return clipN(s, 64)
}

func clipN(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "...(" + strconv.Itoa(len(s)) + " bytes)"
}

func knownType(t string) bool {
	switch t {
	case argParam, argPubKey, argSig, argID, argAddress, argInt, argHash, argText:
		return true
	}
	return false
}

// ValidationError is a request the relayer refuses to forward.
type ValidationError struct {
	Status int // HTTP status
	Msg    string
}

func (e *ValidationError) Error() string { return e.Msg }

func refuse(status int, format string, a ...any) error {
	return &ValidationError{Status: status, Msg: fmt.Sprintf(format, a...)}
}

var (
	reID        = regexp.MustCompile(`^(pq1[0-9a-f]{64}|g1[02-9ac-hj-np-z]{38})$`)
	reAddress   = regexp.MustCompile(`^g1[02-9ac-hj-np-z]{38}$`)
	reHash      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reRealmName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

// Validator checks requests against the allowlist.
type Validator struct {
	entries   map[string]Entry  // "path.Func" -> entry
	paths     map[string]string // short name or full path -> full path
	allow128f bool
}

func NewValidator(entries []Entry, realms map[string]string, allow128f bool) (*Validator, error) {
	v := &Validator{entries: map[string]Entry{}, paths: map[string]string{}, allow128f: allow128f}
	for short, path := range realms {
		v.paths[short] = path
		v.paths[path] = path
	}
	for _, e := range entries {
		path, ok := realms[e.Realm]
		if !ok {
			return nil, fmt.Errorf("allowlist names realm %q, which has no configured path", e.Realm)
		}
		v.entries[path+"."+e.Func] = e
	}
	return v, nil
}

// Checked is a validated call, ready to send.
type Checked struct {
	Path      string
	Func      string
	Args      []string
	GasWanted int64
	ID        string // the identity the call acts for, if any (for logs)
	ArgSizes  []int  // byte length of each argument (for logs)
	PoW       bool   // a proof of work bound to Subject is required
	Subject   string // the public-key argument (base64)
	Class     string // budget class
}

// Check validates realm, function and arguments. The realm may be given as
// its short name ("pqboard") or its full path.
func (v *Validator) Check(realm, fn string, args []string) (*Checked, error) {
	path, ok := v.paths[realm]
	if !ok {
		return nil, refuse(403, "realm %q is not served by this relayer", clip(realm))
	}
	e, ok := v.entries[path+"."+fn]
	if !ok {
		return nil, refuse(403, "%s.%s is not on this relayer's allowlist", path, clip(fn))
	}
	if len(args) != len(e.Args) {
		return nil, refuse(400, "%s takes %d arguments, got %d", e.Func, len(e.Args), len(args))
	}
	c := &Checked{Path: path, Func: fn, Args: args, GasWanted: e.GasWanted, PoW: e.PoW, Class: e.Class}
	for i, spec := range e.Args {
		if err := v.checkArg(spec, args[i]); err != nil {
			return nil, refuse(400, "argument %d (%s): %v", i, spec.Name, err)
		}
		if spec.Type == argID {
			c.ID = args[i]
		}
		if spec.Type == argPubKey && c.Subject == "" {
			c.Subject = args[i]
		}
		c.ArgSizes = append(c.ArgSizes, len(args[i]))
	}
	return c, nil
}

func (v *Validator) checkArg(spec ArgSpec, s string) error {
	switch spec.Type {
	case argParam:
		if s == param128s || (s == param128f && v.allow128f) {
			return nil
		}
		return fmt.Errorf("parameter set %q is not accepted here", clip(s))
	case argPubKey:
		return checkB64(s, pkSize)
	case argSig:
		if v.allow128f {
			return checkB64(s, sigSize128, sigSize128f)
		}
		return checkB64(s, sigSize128)
	case argID:
		if !reID.MatchString(s) {
			return errors.New("not a pqid identity (pq1<64 hex> or a g1 address)")
		}
	case argAddress:
		if !reAddress.MatchString(s) {
			return errors.New("not a g1 address")
		}
	case argInt:
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 0 || strconv.FormatInt(n, 10) != s {
			return errors.New("not a canonical non-negative decimal integer")
		}
	case argHash:
		if !reHash.MatchString(s) {
			return errors.New("not 64 lower-case hex digits")
		}
	case argText:
		if len(s) < spec.Min || len(s) > spec.Max || !utf8.ValidString(s) {
			return fmt.Errorf("must be %d to %d bytes of UTF-8", spec.Min, spec.Max)
		}
		for _, r := range s {
			if r < 0x20 || r == 0x7f {
				return errors.New("control characters are not allowed")
			}
		}
	default:
		return fmt.Errorf("unknown argument type %q", spec.Type)
	}
	return nil
}

// checkB64 accepts only canonical standard base64 (as the VM keeper
// decodes []byte arguments) of one of the given decoded sizes. The length is
// checked before decoding.
func checkB64(s string, sizes ...int) error {
	enc := base64.StdEncoding
	for _, n := range sizes {
		if len(s) != enc.EncodedLen(n) {
			continue
		}
		b, err := enc.DecodeString(s)
		if err != nil || len(b) != n || enc.EncodeToString(b) != s {
			return errors.New("not canonical base64")
		}
		return nil
	}
	return fmt.Errorf("want base64 of %v bytes, got %d characters", sizes, len(s))
}

// PublicEntry describes one allowlist entry for /v1/config.
type PublicEntry struct {
	Realm     string    `json:"realm"`
	Path      string    `json:"path"`
	Func      string    `json:"func"`
	GasWanted int64     `json:"gasWanted"`
	Args      []ArgSpec `json:"args"`
	PoW       bool      `json:"pow,omitempty"`
	Class     string    `json:"class,omitempty"`
}

func publicAllowlist(entries []Entry, realms map[string]string) []PublicEntry {
	out := make([]PublicEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, PublicEntry{Realm: e.Realm, Path: realms[e.Realm], Func: e.Func, GasWanted: e.GasWanted, Args: e.Args,
			PoW: e.PoW, Class: e.Class})
	}
	return out
}
