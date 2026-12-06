package main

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

// GnoChain submits calls with gnoclient, signing with the relayer's key.
type GnoChain struct {
	client     *gnoclient.Client
	addr       crypto.Address
	gasFee     string
	maxDeposit std.Coins
}

// KeySource says where the relayer key comes from. The secret fields are
// only read here; nothing else keeps them.
type KeySource struct {
	Mnemonic    string
	KeybaseDir  string
	KeyName     string
	KeyPassword string
}

func NewGnoChain(rpcURL, chainID, gasFee, maxDeposit string, ks KeySource) (*GnoChain, error) {
	signer, err := newSigner(chainID, ks)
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
	return &GnoChain{
		client:     &gnoclient.Client{Signer: signer, RPCClient: rpc},
		addr:       info.GetAddress(),
		gasFee:     gasFee,
		maxDeposit: dep,
	}, nil
}

func newSigner(chainID string, ks KeySource) (gnoclient.Signer, error) {
	switch {
	case ks.Mnemonic != "" && ks.KeybaseDir != "":
		return nil, errors.New("set either a mnemonic or a keybase directory, not both")
	case ks.Mnemonic != "":
		s, err := gnoclient.SignerFromBip39(ks.Mnemonic, chainID, "", 0, 0)
		if err != nil {
			return nil, errors.New("relayer mnemonic is not valid") // never echo it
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
	return nil, errors.New("no relayer key: set RELAYER_MNEMONIC or RELAYER_KEYBASE_DIR + RELAYER_KEY_NAME")
}

func (g *GnoChain) Address() string { return g.addr.String() }

// Balance returns the relayer's ugnot balance.
func (g *GnoChain) Balance() (int64, error) {
	coins, _, err := g.client.QueryBalance(g.addr)
	if err != nil {
		return 0, err
	}
	return coins.AmountOf("ugnot"), nil
}

func (g *GnoChain) Height() (int64, error) { return g.client.LatestBlockHeight() }

// Submit signs one MsgCall (no coins sent), optionally simulates it and
// refuses to broadcast a call that fails, then broadcasts and waits for the
// block. The account and sequence numbers are read from the node each time;
// the queue runs one Submit at a time and broadcast waits for commit, so
// the sequence read is always current.
func (g *GnoChain) Submit(_ context.Context, c *Checked, simulate bool) (Result, error) {
	msg := vm.MsgCall{Caller: g.addr, PkgPath: c.Path, Func: c.Func, Args: c.Args, MaxDeposit: g.maxDeposit}
	tx, err := gnoclient.NewCallTx(gnoclient.BaseTxCfg{GasFee: g.gasFee, GasWanted: c.GasWanted}, msg)
	if err != nil {
		return Result{}, fmt.Errorf("building tx: %v", err)
	}
	signed, err := g.client.SignTx(*tx, 0, 0)
	if err != nil {
		return Result{}, fmt.Errorf("signing tx: %v", err)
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
			return Result{}, fmt.Errorf("simulation: %v", err)
		}
		if dr.IsErr() {
			return Result{GasUsed: dr.GasUsed, Error: chainError(dr.Error, dr.Log)}, nil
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
		r.Error = chainError(bres.CheckTx.Error, bres.CheckTx.Log)
	case bres.DeliverTx.IsErr():
		r.GasUsed = bres.DeliverTx.GasUsed
		r.Error = chainError(bres.DeliverTx.Error, bres.DeliverTx.Log)
	default:
		r.GasUsed = bres.DeliverTx.GasUsed
	}
	if after, aerr := g.Balance(); berr == nil && aerr == nil {
		r.UgnotSpent = before - after
	}
	return r, nil
}

var reFormat = regexp.MustCompile(`format:("(?:[^"\\]|\\.)*")`)

// chainError returns a short, public error: the realm's panic message
// (the "Data:" line of the tm2 error log, unwrapped from errors.FmtError),
// without the VM's traces. Anything else is cut to its first line.
func chainError(e abci.Error, log string) string {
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
