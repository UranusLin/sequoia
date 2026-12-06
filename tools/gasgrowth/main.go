// Command gasgrowth measures how the gas of pqid.Register, pqboard.Post and
// pqnotary.Attest changes as the realms fill up (docs/e2e-gnodev.md).
//
// Gas varies by a few million between signatures (WOTS+ chain lengths depend
// on the signed bytes), more than the effect being measured. So the probes
// are fixed: one Register of a key that is never registered, one Post and one
// Attest by an identity that never posts or attests, each signed once with a
// far deadline. At every checkpoint the identical call is simulated (never
// broadcast), so the signature work is the same every time and any change in
// gas comes from the state. Between checkpoints, filler identities register
// and post for real; their own gas is recorded too.
//
// Run it through tools/gas-growth.sh, which starts a fresh gnodev.
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/gnolang/gno/gno.land/pkg/gnoclient"
	"github.com/gnolang/gno/gno.land/pkg/sdk/vm"
	rpcclient "github.com/gnolang/gno/tm2/pkg/bft/rpc/client"
	"github.com/gnolang/gno/tm2/pkg/std"
)

const param = "SLH-DSA-SHA2-128s"

var b64 = base64.StdEncoding

type key struct {
	pk   []byte
	priv slhdsa.PrivateKey
}

// detKey makes a deterministic key from a label, so runs are repeatable.
type stream struct {
	label string
	n     uint64
	buf   []byte
}

func (s *stream) Read(p []byte) (int, error) {
	for len(s.buf) < len(p) {
		var c [8]byte
		binary.BigEndian.PutUint64(c[:], s.n)
		s.n++
		h := sha256.Sum256(append([]byte(s.label), c[:]...))
		s.buf = append(s.buf, h[:]...)
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

func newKey(label string) *key {
	pub, priv, err := slhdsa.GenerateKey(&stream{label: "gasgrowth " + label}, slhdsa.SHA2_128s)
	if err != nil {
		log.Fatal(err)
	}
	pk, _ := pub.MarshalBinary()
	return &key{pk: pk, priv: priv}
}

func (k *key) sign(msg []byte) []byte {
	sig, err := slhdsa.SignDeterministic(&k.priv, slhdsa.NewMessage(msg), []byte("pqid/v3"))
	if err != nil {
		log.Fatal(err)
	}
	return sig
}

func standaloneID(pk []byte) string {
	var b []byte
	b = binary.BigEndian.AppendUint32(b, uint32(len("sequoia/id")))
	b = append(b, "sequoia/id"...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(param)))
	b = append(b, param...)
	b = append(b, pk...)
	h := sha256.Sum256(b)
	return "pq1" + hex.EncodeToString(h[:])
}

type runner struct {
	c                   *gnoclient.Client
	addr                string
	pqid, board, notary string
	gasWanted           int64
}

var reStr = regexp.MustCompile(`^\("(.*)" string\)$`)

func (r *runner) digest(pkg, expr string) []byte {
	s, _, err := r.c.QEval(pkg, expr)
	if err != nil {
		log.Fatalf("qeval %s.%s: %v", pkg, expr, err)
	}
	m := reStr.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		log.Fatalf("qeval %s: %q", expr, s)
	}
	b, err := b64.DecodeString(m[1])
	if err != nil {
		log.Fatal(err)
	}
	return b
}

func (r *runner) height() int64 {
	h, err := r.c.LatestBlockHeight()
	if err != nil {
		log.Fatal(err)
	}
	return h
}

func (r *runner) tx(pkg, fn string, args ...string) *std.Tx {
	caller, _ := r.c.Signer.Info()
	msg := vm.MsgCall{Caller: caller.GetAddress(), PkgPath: pkg, Func: fn, Args: args,
		MaxDeposit: std.NewCoins(std.NewCoin("ugnot", 10_000_000))}
	tx, err := gnoclient.NewCallTx(gnoclient.BaseTxCfg{GasFee: "1000000ugnot", GasWanted: r.gasWanted}, msg)
	if err != nil {
		log.Fatal(err)
	}
	signed, err := r.c.SignTx(*tx, 0, 0)
	if err != nil {
		log.Fatal(err)
	}
	return signed
}

// simulate runs the call without broadcasting it and returns its gas.
func (r *runner) simulate(pkg, fn string, args ...string) int64 {
	tx := r.tx(pkg, fn, args...)
	for i := range tx.Signatures {
		tx.Signatures[i].Signature = make([]byte, len(tx.Signatures[i].Signature))
	}
	res, err := r.c.SimulateResult(tx)
	if err != nil {
		log.Fatalf("simulate %s: %v", fn, err)
	}
	if res.IsErr() {
		log.Fatalf("simulate %s failed: %s", fn, res.Log)
	}
	return res.GasUsed
}

// send broadcasts and waits for the block; it returns gas and storage delta.
func (r *runner) send(pkg, fn string, args ...string) (int64, int64) {
	res, err := r.c.BroadcastTxCommit(r.tx(pkg, fn, args...))
	if err != nil {
		log.Fatalf("broadcast %s: %v", fn, err)
	}
	if res.CheckTx.IsErr() || res.DeliverTx.IsErr() {
		log.Fatalf("%s failed: %s %s", fn, res.CheckTx.Log, res.DeliverTx.Log)
	}
	var delta int64
	for _, ev := range res.DeliverTx.Events {
		if b, err := json.Marshal(ev); err == nil {
			if m := regexp.MustCompile(`"BytesDelta":(-?\d+)`).FindSubmatch(b); m != nil {
				d, _ := strconv.ParseInt(string(m[1]), 10, 64)
				delta += d
			}
		}
	}
	return res.DeliverTx.GasUsed, delta
}

type point struct {
	Phase       string `json:"phase"`
	N           int    `json:"n"` // identities registered (phase register) or posts made (phase post) so far, probes excluded
	Height      int64  `json:"height"`
	RegisterGas int64  `json:"registerProbeGas"`
	PostGas     int64  `json:"postProbeGas"`
	AttestGas   int64  `json:"attestProbeGas"`
}

type sample struct {
	Phase   string `json:"phase"`
	I       int    `json:"i"`
	Gas     int64  `json:"gas"`
	Storage int64  `json:"storageDelta"`
}

func main() {
	remote := flag.String("remote", "http://127.0.0.1:56657", "node RPC")
	chainID := flag.String("chainid", "dev", "")
	mnemonicFile := flag.String("mnemonic-file", "", "file with the premined account's mnemonic")
	ns := flag.String("ns", "slhgno", "namespace")
	n := flag.Int("n", 1000, "filler identities and posts")
	cps := flag.String("checkpoints", "1,10,20,30,40,100,300,1000", "")
	out := flag.String("out", "gasgrowth.json", "")
	workers := flag.Int("workers", 12, "signing goroutines")
	flag.Parse()

	mn, err := os.ReadFile(*mnemonicFile)
	if err != nil {
		log.Fatal(err)
	}
	signer, err := gnoclient.SignerFromBip39(strings.TrimSpace(string(mn)), *chainID, "", 0, 0)
	if err != nil {
		log.Fatal(err)
	}
	rpc, err := rpcclient.NewHTTPClient(*remote)
	if err != nil {
		log.Fatal(err)
	}
	r := &runner{c: &gnoclient.Client{Signer: signer, RPCClient: rpc}, gasWanted: 300_000_000,
		pqid: "gno.land/r/" + *ns + "/pqid", board: "gno.land/r/" + *ns + "/pqboard", notary: "gno.land/r/" + *ns + "/pqnotary"}
	checkpoints := map[int]bool{}
	for _, s := range strings.Split(*cps, ",") {
		v, _ := strconv.Atoi(s)
		checkpoints[v] = true
	}

	// Probes, signed once with a far deadline.
	far := r.height() + 28000
	dl := strconv.FormatInt(far, 10)
	rk, pk := newKey("register-probe"), newKey("post-probe")
	pid := standaloneID(pk.pk)
	regMsg := r.digest(r.pqid, fmt.Sprintf("DigestRegister(%q, %q, %d)", param, b64.EncodeToString(rk.pk), far))
	regArgs := []string{param, b64.EncodeToString(rk.pk), dl, b64.EncodeToString(rk.sign(regMsg))}
	pm := r.digest(r.pqid, fmt.Sprintf("DigestRegister(%q, %q, %d)", param, b64.EncodeToString(pk.pk), far))
	r.send(r.pqid, "Register", param, b64.EncodeToString(pk.pk), dl, b64.EncodeToString(pk.sign(pm)))
	postMsg := r.digest(r.board, fmt.Sprintf("DigestPost(%q, %q, %d)", pid, "probe", far))
	postArgs := []string{pid, "probe", dl, b64.EncodeToString(pk.sign(postMsg))}
	hash := strings.Repeat("ab", 32)
	attMsg := r.digest(r.notary, fmt.Sprintf("DigestAttest(%q, %q, %q, %d)", pid, hash, "probe", far))
	attArgs := []string{pid, hash, "probe", dl, b64.EncodeToString(pk.sign(attMsg))}
	probe := func(phase string, i int) point {
		p := point{Phase: phase, N: i, Height: r.height(),
			RegisterGas: r.simulate(r.pqid, "Register", regArgs...),
			PostGas:     r.simulate(r.board, "Post", postArgs...),
			AttestGas:   r.simulate(r.notary, "Attest", attArgs...)}
		log.Printf("%s n=%d register %d post %d attest %d", phase, i, p.RegisterGas, p.PostGas, p.AttestGas)
		return p
	}
	var points []point
	var samples []sample
	points = append(points, probe("register", 0))

	// Filler keys, made and signed in parallel ahead of submission.
	keys := make([]*key, *n)
	var wg sync.WaitGroup
	jobs := make(chan int)
	for w := 0; w < *workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				keys[i] = newKey("filler " + strconv.Itoa(i))
			}
		}()
	}
	t0 := time.Now()
	for i := 0; i < *n; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	log.Printf("%d keys in %s", *n, time.Since(t0))

	// signAll signs one message per filler with a far deadline, in parallel.
	signAll := func(msgFor func(i int) []byte) [][]byte {
		sigs := make([][]byte, *n)
		msgs := make([][]byte, *n)
		for i := range msgs {
			msgs[i] = msgFor(i)
		}
		jobs := make(chan int)
		var wg sync.WaitGroup
		for w := 0; w < *workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range jobs {
					sigs[i] = keys[i].sign(msgs[i])
				}
			}()
		}
		for i := 0; i < *n; i++ {
			jobs <- i
		}
		close(jobs)
		wg.Wait()
		return sigs
	}
	far = r.height() + 28000
	dl = strconv.FormatInt(far, 10)
	t0 = time.Now()
	regSigs := signAll(func(i int) []byte {
		return r.digest(r.pqid, fmt.Sprintf("DigestRegister(%q, %q, %d)", param, b64.EncodeToString(keys[i].pk), far))
	})
	log.Printf("signed %d registrations in %s", *n, time.Since(t0))
	t0 = time.Now()
	for i := 0; i < *n; i++ {
		g, d := r.send(r.pqid, "Register", param, b64.EncodeToString(keys[i].pk), dl, b64.EncodeToString(regSigs[i]))
		samples = append(samples, sample{"register", i + 1, g, d})
		if checkpoints[i+1] {
			points = append(points, probe("register", i+1))
		}
	}
	log.Printf("registered %d in %s", *n, time.Since(t0))

	// Each filler identity posts once (nonce 0, no cooldown between them).
	t0 = time.Now()
	postSigs := signAll(func(i int) []byte {
		return r.digest(r.board, fmt.Sprintf("DigestPost(%q, %q, %d)", standaloneID(keys[i].pk), "filler post "+strconv.Itoa(i), far))
	})
	log.Printf("signed %d posts in %s", *n, time.Since(t0))
	points = append(points, probe("post", 0))
	t0 = time.Now()
	for i := 0; i < *n; i++ {
		id := standaloneID(keys[i].pk)
		g, d := r.send(r.board, "Post", id, "filler post "+strconv.Itoa(i), dl, b64.EncodeToString(postSigs[i]))
		samples = append(samples, sample{"post", i + 1, g, d})
		if checkpoints[i+1] {
			points = append(points, probe("post", i+1))
		}
	}
	log.Printf("posted %d in %s", *n, time.Since(t0))

	sort.SliceStable(points, func(a, b int) bool { return false })
	data, _ := json.MarshalIndent(map[string]any{"points": points, "samples": samples}, "", " ")
	if err := os.WriteFile(*out, data, 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("wrote %s\n", *out)
}
