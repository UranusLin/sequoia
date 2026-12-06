package gnochain

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gnolang/gno/gno.land/pkg/gnoland"
	"github.com/gnolang/gno/tm2/pkg/amino"
	abci "github.com/gnolang/gno/tm2/pkg/bft/abci/types"
	ctypes "github.com/gnolang/gno/tm2/pkg/bft/rpc/core/types"
	"github.com/gnolang/gno/tm2/pkg/std"
)

// fakeNode answers tm2 JSON-RPC: the account query succeeds, the simulation
// query fails as given, and any broadcast is counted.
func fakeNode(t *testing.T, simulate func(w http.ResponseWriter, id json.RawMessage)) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var broadcasts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Path string `json:"path"`
			} `json:"params"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		switch {
		case strings.HasPrefix(req.Method, "broadcast"):
			broadcasts.Add(1)
			http.Error(w, "no", http.StatusInternalServerError)
		case req.Method == "abci_query" && strings.HasPrefix(req.Params.Path, "auth/accounts/"):
			acc := gnoland.GnoAccount{BaseAccount: std.BaseAccount{AccountNumber: 7, Sequence: 3}}
			data := amino.MustMarshalJSON(acc)
			res := ctypes.ResultABCIQuery{Response: abci.ResponseQuery{ResponseBase: abci.ResponseBase{Data: data}}}
			writeRPC(w, req.ID, res)
		case req.Method == "abci_query" && req.Params.Path == ".app/simulate":
			simulate(w, req.ID)
		default:
			http.Error(w, "unexpected "+req.Method, http.StatusNotImplemented)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &broadcasts
}

func writeRPC(w http.ResponseWriter, id json.RawMessage, result any) {
	w.Header().Set("Content-Type", "application/json")
	out := map[string]any{"jsonrpc": "2.0", "id": id, "result": json.RawMessage(amino.MustMarshalJSON(result))}
	_ = json.NewEncoder(w).Encode(out)
}

// TestSubmitSimulationRPCFailureIsNotBroadcast: when the node does not
// answer the simulation, Submit returns an error that says the call was
// certainly not broadcast (so the funder may release its reservation), and
// nothing is broadcast.
func TestSubmitSimulationRPCFailureIsNotBroadcast(t *testing.T) {
	for name, sim := range map[string]func(http.ResponseWriter, json.RawMessage){
		"http 500": func(w http.ResponseWriter, _ json.RawMessage) { http.Error(w, "down", http.StatusInternalServerError) },
		"rpc error": func(w http.ResponseWriter, id json.RawMessage) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32603, "message": "internal"}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv, broadcasts := fakeNode(t, sim)
			c, err := New(srv.URL, "dev", "1000000ugnot", "1000000ugnot", KeySource{Mnemonic: testMnemonic(t)})
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Submit(t.Context(), Call{Path: "gno.land/r/x/y", Func: "F", GasWanted: 1_000_000}, true)
			if err == nil || !errors.Is(err, ErrNotBroadcast) || !strings.HasPrefix(err.Error(), "simulation:") {
				t.Fatalf("err = %v, want one wrapping ErrNotBroadcast", err)
			}
			if n := broadcasts.Load(); n != 0 {
				t.Fatalf("%d broadcasts after a failed simulation", n)
			}
		})
	}
}

// TestSubmitBroadcastFailureIsUnknown: an error from the broadcast itself
// is an unknown outcome, not "not broadcast".
func TestSubmitBroadcastFailureIsUnknown(t *testing.T) {
	srv, broadcasts := fakeNode(t, nil)
	c, err := New(srv.URL, "dev", "1000000ugnot", "1000000ugnot", KeySource{Mnemonic: testMnemonic(t)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Submit(t.Context(), Call{Path: "gno.land/r/x/y", Func: "F", GasWanted: 1_000_000}, false)
	if err == nil || errors.Is(err, ErrNotBroadcast) {
		t.Fatalf("err = %v, want an unknown-outcome error", err)
	}
	if broadcasts.Load() != 1 {
		t.Fatal("the broadcast was not attempted")
	}
}
