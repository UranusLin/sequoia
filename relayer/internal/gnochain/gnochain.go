// Package gnochain is the Gno node side shared by the relayer and the demo
// funder: the service key (from a mnemonic or a gnokey keybase, never
// logged), reads (height, balance, qeval) and one-at-a-time MsgCall
// submission with optional simulation.
package gnochain

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gnolang/gno/gno.land/pkg/gnoclient"
	"github.com/gnolang/gno/gno.land/pkg/sdk/vm"
	abci "github.com/gnolang/gno/tm2/pkg/bft/abci/types"
	rpcclient "github.com/gnolang/gno/tm2/pkg/bft/rpc/client"
	"github.com/gnolang/gno/tm2/pkg/crypto"
	"github.com/gnolang/gno/tm2/pkg/crypto/keys"
	"github.com/gnolang/gno/tm2/pkg/std"
)

// Result is the outcome of one call.
type Result struct {
	TxHash  string `json:"txHash,omitempty"`
	Height  int64  `json:"height,omitempty"`
	GasUsed int64  `json:"gasUsed"`
	// Broadcast is false when the call was refused after simulation, so it
	// never reached a block and cost no fee.
	Broadcast bool `json:"broadcast"`
	// Error is the chain's error, including the realm's panic message, when
	// the call failed in simulation or in its block. It is public chain data.
	Error string `json:"error,omitempty"`
	// UgnotSpent is the account's balance change: fee, storage deposit and
	// any coins sent.
	UgnotSpent int64 `json:"ugnotSpent"`
}

// ErrNotBroadcast is wrapped by every Submit error that happened before the
// transaction was handed to the node for broadcast (building, signing, the
// simulation RPC): the call certainly did not happen and may be retried. Any
// other Submit error means the outcome is unknown: the transaction may have
// been broadcast and may still land.
var ErrNotBroadcast = errors.New("not broadcast")

// Call is one MsgCall to send.
type Call struct {
	Path, Func string
	Args       []string
	Send       std.Coins // coins attached (the funder's deposit); the relayer never sets it
	GasWanted  int64
}

// Chain submits calls with gnoclient, signing with the service's key.
type Chain struct {
	client     *gnoclient.Client
	addr       crypto.Address
	gasFee     string
	maxDeposit std.Coins
}

// KeySource says where the service key comes from. The secret fields are
// only read here; nothing else keeps them.
type KeySource struct {
	Mnemonic    string
	KeybaseDir  string
	KeyName     string
	KeyPassword string
}

// LoadKeySource reads <prefix>_MNEMONIC, <prefix>_KEYBASE_DIR,
// <prefix>_KEY_NAME and <prefix>_KEY_PASSWORD, and removes the two secrets
// from the process environment, so nothing started later, and no dump of
// the environment, sees them.
func LoadKeySource(prefix string, getenv func(string) string, unset func(string) error) KeySource {
	ks := KeySource{
		Mnemonic:    strings.TrimSpace(getenv(prefix + "_MNEMONIC")),
		KeybaseDir:  getenv(prefix + "_KEYBASE_DIR"),
		KeyName:     getenv(prefix + "_KEY_NAME"),
		KeyPassword: getenv(prefix + "_KEY_PASSWORD"),
	}
	for _, k := range []string{prefix + "_MNEMONIC", prefix + "_KEY_PASSWORD"} {
		_ = unset(k)
	}
	return ks
}

// New connects to rpcURL and loads the key.
func New(rpcURL, chainID, gasFee, maxDeposit string, ks KeySource) (*Chain, error) {
	signer, err := NewSigner(chainID, ks)
	if err != nil {
		return nil, err
	}
	info, err := signer.Info()
	if err != nil {
		return nil, err
	}
	rpc, err := rpcclient.NewHTTPClient(rpcURL, rpcclient.WithRequestTimeout(90*time.Second))
	if err != nil {
		return nil, err
	}
	dep, err := std.ParseCoins(maxDeposit)
	if err != nil {
		return nil, fmt.Errorf("max deposit %q: %v", maxDeposit, err)
	}
	if _, err := std.ParseCoin(gasFee); err != nil {
		return nil, fmt.Errorf("gas fee %q: %v", gasFee, err)
	}
	return &Chain{
		client:     &gnoclient.Client{Signer: signer, RPCClient: rpc},
		addr:       info.GetAddress(),
		gasFee:     gasFee,
		maxDeposit: dep,
	}, nil
}

// NewSigner returns a signer for the key in ks. Errors never echo the key.
func NewSigner(chainID string, ks KeySource) (gnoclient.Signer, error) {
	switch {
	case ks.Mnemonic != "" && ks.KeybaseDir != "":
		return nil, errors.New("set either a mnemonic or a keybase directory, not both")
	case ks.Mnemonic != "":
		s, err := gnoclient.SignerFromBip39(ks.Mnemonic, chainID, "", 0, 0)
		if err != nil {
			return nil, errors.New("mnemonic is not valid") // never echo it
		}
		return s, nil
	case ks.KeybaseDir != "":
		if ks.KeyName == "" {
			return nil, errors.New("a keybase directory needs a key name")
		}
		kb, err := keys.NewKeyBaseFromDir(ks.KeybaseDir)
		if err != nil {
			return nil, fmt.Errorf("keybase: %v", err)
		}
		s := gnoclient.SignerFromKeybase{Keybase: kb, Account: ks.KeyName, Password: ks.KeyPassword, ChainID: chainID}
		if err := s.Validate(); err != nil {
			return nil, fmt.Errorf("keybase key %q: cannot sign with it (wrong name or password)", ks.KeyName)
		}
		return s, nil
	}
	return nil, errors.New("no key: set a mnemonic, or a keybase directory and key name")
}

func (g *Chain) Address() string { return g.addr.String() }

// Balance returns the account's ugnot balance.
func (g *Chain) Balance() (int64, error) {
	coins, _, err := g.client.QueryBalance(g.addr)
	if err != nil {
		return 0, err
	}
	return coins.AmountOf("ugnot"), nil
}

func (g *Chain) Height() (int64, error) { return g.client.LatestBlockHeight() }

// QEval evaluates expr in the realm at pkgPath and returns the raw result,
// e.g. `("active" string)`.
func (g *Chain) QEval(pkgPath, expr string) (string, error) {
	s, _, err := g.client.QEval(pkgPath, expr)
	return s, err
}

// Submit signs one MsgCall, optionally simulates it and refuses to
// broadcast a call that fails, then broadcasts and waits for the block. The
// account and sequence numbers are read from the node each time; callers
// run one Submit at a time and broadcast waits for commit, so the sequence
// read is always current.
func (g *Chain) Submit(_ context.Context, c Call, simulate bool) (Result, error) {
	msg := vm.MsgCall{Caller: g.addr, Send: c.Send, PkgPath: c.Path, Func: c.Func, Args: c.Args, MaxDeposit: g.maxDeposit}
	tx, err := gnoclient.NewCallTx(gnoclient.BaseTxCfg{GasFee: g.gasFee, GasWanted: c.GasWanted}, msg)
	if err != nil {
		return Result{}, fmt.Errorf("building tx: %v (%w)", err, ErrNotBroadcast)
	}
	signed, err := g.client.SignTx(*tx, 0, 0)
	if err != nil {
		return Result{}, fmt.Errorf("signing tx: %v (%w)", err, ErrNotBroadcast)
	}

	if simulate {
		// Simulate with the signature bytes zeroed, as gnokey does: a
		// MsgCall is not signature-checked in simulation, and the node
		// then never holds a broadcastable copy of a call we refuse.
		sim := *signed
		sim.Signatures = make([]std.Signature, len(signed.Signatures))
		for i, s := range signed.Signatures {
			sim.Signatures[i] = s
			sim.Signatures[i].Signature = make([]byte, len(s.Signature))
		}
		dr, err := g.client.SimulateResult(&sim)
		if err != nil {
			return Result{}, fmt.Errorf("simulation: %v (%w)", err, ErrNotBroadcast)
		}
		if dr.IsErr() {
			return Result{GasUsed: dr.GasUsed, Error: ChainError(dr.Error, dr.Log)}, nil
		}
	}

	before, berr := g.Balance()
	bres, err := g.client.BroadcastTxCommit(signed)
	if bres == nil {
		return Result{}, fmt.Errorf("broadcast: %v", err)
	}
	r := Result{TxHash: base64.StdEncoding.EncodeToString(bres.Hash), Height: bres.Height, Broadcast: true}
	switch {
	case bres.CheckTx.IsErr():
		r.Broadcast = false // refused by the mempool: not in a block, no fee
		r.Error = ChainError(bres.CheckTx.Error, bres.CheckTx.Log)
	case bres.DeliverTx.IsErr():
		r.GasUsed = bres.DeliverTx.GasUsed
		r.Error = ChainError(bres.DeliverTx.Error, bres.DeliverTx.Log)
	default:
		r.GasUsed = bres.DeliverTx.GasUsed
	}
	if after, aerr := g.Balance(); berr == nil && aerr == nil {
		r.UgnotSpent = before - after
	}
	return r, nil
}

var reFormat = regexp.MustCompile(`format:("(?:[^"\\]|\\.)*")`)

// ChainError returns a short, public error: the realm's panic message
// (the "Data:" line of the tm2 error log, unwrapped from errors.FmtError),
// without the VM's traces. Anything else is cut to its first line.
func ChainError(e abci.Error, log string) string {
	s := strings.TrimSpace(log)
	if s == "" && e != nil {
		s = e.Error()
	}
	out := s
	if i := strings.Index(s, "\n"); i >= 0 {
		out = s[:i]
	}
	for _, line := range strings.Split(s, "\n") {
		data, ok := strings.CutPrefix(strings.TrimSpace(line), "Data: ")
		if !ok {
			continue
		}
		out = data
		if m := reFormat.FindStringSubmatch(data); m != nil {
			if u, err := strconv.Unquote(m[1]); err == nil {
				out = u
			}
		} else if u, err := strconv.Unquote(data); err == nil {
			out = u
		}
		break
	}
	if len(out) > 600 {
		out = out[:600] + "..."
	}
	return out
}

var reQevalString = regexp.MustCompile(`^\((".*") string\)$`)

// QEvalString parses a single string result of qeval: `("x" string)`, or
// `( string)`, which Gno v1.8.1 prints for a string never assigned.
func QEvalString(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "( string)" {
		return "", nil
	}
	m := reQevalString.FindStringSubmatch(s)
	if m == nil {
		return "", fmt.Errorf("unexpected qeval result %.80q", s)
	}
	return strconv.Unquote(m[1])
}

// Reader is a read-only node client: qeval, no key. The funder's
// reconcile command uses it.
type Reader struct{ client *gnoclient.Client }

func NewReader(rpcURL string) (*Reader, error) {
	rpc, err := rpcclient.NewHTTPClient(rpcURL, rpcclient.WithRequestTimeout(30*time.Second))
	if err != nil {
		return nil, err
	}
	return &Reader{client: &gnoclient.Client{RPCClient: rpc}}, nil
}

func (r *Reader) QEval(pkgPath, expr string) (string, error) {
	s, _, err := r.client.QEval(pkgPath, expr)
	return s, err
}

var reQevalInt = regexp.MustCompile(`^\((-?[0-9]+) int(64)?\)$`)

// QEvalInt64 parses a single integer result of qeval: `(123 int64)`.
func QEvalInt64(raw string) (int64, error) {
	m := reQevalInt.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return 0, fmt.Errorf("unexpected qeval result %.80q", strings.TrimSpace(raw))
	}
	return strconv.ParseInt(m[1], 10, 64)
}
