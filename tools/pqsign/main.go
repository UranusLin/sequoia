// Command pqsign keeps an SLH-DSA key in a local file and signs pqid
// messages with it.
//
// It never builds a pqid message itself. For every action it asks a realm
// for the exact bytes to sign with `gnokey query vm/qeval` (pqid's Digest
// helpers, or the Digest helper of the realm being called), decodes the
// length-prefixed fields to show them, and refuses to sign unless they name
// the expected chain, registry, action, caller realm, identity, key,
// deadline and payload, and the deadline is no more than MaxDeadlineWindow
// blocks after the node's current height. It then signs with CIRCL and
// prints the `gnokey maketx call` command, or runs it with -broadcast.
//
// Usage:
//
//	pqsign keygen   -out alice.key [-param SLH-DSA-SHA2-128s]
//	pqsign pubkey   -key alice.key                 parameter set, public key, standalone ID
//	pqsign bind     -key alice.key -addr g1... -from <gnokey key of that address>
//	pqsign register -key alice.key -from <any gnokey key>
//	pqsign rotate   -key alice.key -new alice2.key -id <ID> -from <any>
//	pqsign revoke   -key alice.key -id <ID> -from <any>
//	pqsign withdraw -key alice.key -id <ID> -to g1... -amount 1000 -from <any>
//	pqsign call     -key alice.key -id <ID> -realm <path> -func <Func> -digest '<DigestExpr>' \
//	                -payload '<exact payload>' -args ... -from <any>
//	pqsign sign     -key alice.key -msg <base64 message> [-remote host:port]
//
// In -digest and -args of call, {id} and {deadline} are replaced by the
// identity and the deadline; the signature is appended as the last -args.
// The deadline is -deadline, or the current height plus -ttl (default 100
// blocks), read from the node's /status. Either way it must be at most
// maxDeadlineWindow blocks after that height.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
)

const sigContext = "pqid/v3"

// maxDeadlineWindow is pqid.MaxDeadlineWindow (r/pqid/message.gno; a test
// checks that they agree). pqsign refuses to sign a message whose deadline
// is further than this above the node's current height: the realm would
// refuse it anyway, and a long-lived signature is a bearer instrument for
// whoever holds it.
const maxDeadlineWindow = 28800

var b64 = base64.StdEncoding

// keyFile is the on-disk key format (JSON, mode 0600).
type keyFile struct {
	Param string `json:"param"`
	PK    string `json:"pk"` // base64, 32 bytes
	SK    string `json:"sk"` // base64, 64 bytes (FIPS 205 SK.seed||SK.prf||PK.seed||PK.root)
}

type key struct {
	param string
	pk    []byte
	priv  slhdsa.PrivateKey
	pub   slhdsa.PublicKey
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "keygen":
		err = cmdKeygen(args)
	case "pubkey":
		err = cmdPubkey(args)
	case "sign":
		err = cmdSign(args)
	case "bind", "register", "rotate", "revoke", "withdraw", "call":
		err = cmdAction(cmd, args)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqsign:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: pqsign keygen|pubkey|bind|register|rotate|revoke|withdraw|call|sign [flags]  (pqsign <cmd> -h for flags)")
	os.Exit(2)
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "", "key file to create (refuses to overwrite)")
	param := fs.String("param", "SLH-DSA-SHA2-128s", "parameter set: SLH-DSA-SHA2-128s or SLH-DSA-SHA2-128f")
	fs.Parse(args)
	if *out == "" {
		return errors.New("keygen: -out is required")
	}
	id, err := paramID(*param)
	if err != nil {
		return err
	}
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, id)
	if err != nil {
		return err
	}
	pk, _ := pub.MarshalBinary()
	sk, _ := priv.MarshalBinary()
	data, _ := json.MarshalIndent(keyFile{Param: *param, PK: b64.EncodeToString(pk), SK: b64.EncodeToString(sk)}, "", "  ")
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(data, '\n')); err != nil {
		return err
	}
	fmt.Printf("wrote %s\nparameter set: %s\npublic key:    %s\nstandalone ID: %s\n", *out, *param,
		b64.EncodeToString(pk), standaloneID(*param, pk))
	return nil
}

func cmdPubkey(args []string) error {
	fs := flag.NewFlagSet("pubkey", flag.ExitOnError)
	keyPath := fs.String("key", "", "key file")
	fs.Parse(args)
	k, err := loadKey(*keyPath)
	if err != nil {
		return err
	}
	fmt.Println(k.param, b64.EncodeToString(k.pk), standaloneID(k.param, k.pk))
	return nil
}

// cmdSign signs a message obtained elsewhere and prints the base64
// signature. It shows the message, and checks only that it names the
// signing key and that its deadline is within the window above the node's
// current height (read from -remote).
func cmdSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "key file")
	msgB64 := fs.String("msg", "", "base64 message returned by a Digest helper")
	remote := fs.String("remote", "127.0.0.1:26657", "node RPC address, for the current height")
	fs.Parse(args)
	k, err := loadKey(*keyPath)
	if err != nil {
		return err
	}
	msg, err := b64.DecodeString(*msgB64)
	if err != nil {
		return fmt.Errorf("sign: -msg: %v", err)
	}
	m, err := parseMessage(msg)
	if err != nil {
		return err
	}
	fmt.Fprint(os.Stderr, m.describe())
	if !bytes.Equal(m.keyID, keyHash(k.pk)) {
		return errors.New("refusing to sign: the message names another key")
	}
	h, err := chainHeight(*remote)
	if err != nil {
		return fmt.Errorf("reading the chain height from %s: %v", *remote, err)
	}
	if err := checkWindow(m.deadline, h); err != nil {
		return err
	}
	sig, err := k.sign(msg)
	if err != nil {
		return err
	}
	fmt.Println(b64.EncodeToString(sig))
	return nil
}

// checkWindow refuses a deadline that has passed at height h or that is more
// than maxDeadlineWindow blocks after it.
func checkWindow(deadline, h int64) error {
	if deadline < h {
		return fmt.Errorf("refusing to sign: deadline %d is below the current height %d", deadline, h)
	}
	if deadline-h > maxDeadlineWindow {
		return fmt.Errorf("refusing to sign: deadline %d is more than %d blocks after the current height %d",
			deadline, maxDeadlineWindow, h)
	}
	return nil
}

type netFlags struct {
	remote, chainID, pqid, vault, gnokey, home, from, gasFee, simulate string
	gasWanted, deadline, ttl                                           int64
	broadcast, pwStdin                                                 bool
}

func (n *netFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&n.remote, "remote", "127.0.0.1:26657", "node RPC address")
	fs.StringVar(&n.chainID, "chainid", "dev", "chain ID (checked against the one in the message)")
	fs.StringVar(&n.pqid, "pqid", "gno.land/r/slhgno/pqid", "pqid realm path")
	fs.StringVar(&n.vault, "vault", "gno.land/r/slhgno/pqvault", "pqvault realm path")
	fs.StringVar(&n.gnokey, "gnokey", "gnokey", "gnokey binary")
	fs.StringVar(&n.home, "home", "", "gnokey home directory (gnokey's default if empty)")
	fs.StringVar(&n.from, "from", "", "gnokey key name or address that submits the transaction")
	fs.StringVar(&n.gasFee, "gas-fee", "1000000ugnot", "gas fee")
	fs.Int64Var(&n.gasWanted, "gas-wanted", 300_000_000, "gas wanted")
	fs.Int64Var(&n.deadline, "deadline", 0, "last block height at which the signature is valid (0: current height + -ttl)")
	fs.Int64Var(&n.ttl, "ttl", 100, "blocks from now until the deadline, if -deadline is 0")
	fs.StringVar(&n.simulate, "simulate", "test", "gnokey -simulate mode: test, skip or only")
	fs.BoolVar(&n.broadcast, "broadcast", false, "run gnokey maketx call instead of printing it")
	fs.BoolVar(&n.pwStdin, "insecure-password-stdin", false, "pass -insecure-password-stdin to gnokey")
}

// want is what one message must contain before pqsign signs it. keyID is
// SHA-256 of the identity's current key (for bind and register, the new
// key).
type want struct {
	action, caller, id string
	keyID, payload     []byte
}

// request is one message to fetch, check and sign.
type request struct {
	query string // qeval expression returning the base64 message
	key   *key
	want  want
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(s string) error { *m = append(*m, s); return nil }

func cmdAction(cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	var n netFlags
	n.register(fs)
	keyPath := fs.String("key", "", "key file of the key that signs (rotate: the CURRENT key)")
	newKeyPath := fs.String("new", "", "rotate: key file of the new key (it signs too)")
	addr := fs.String("addr", "", "bind: the address to bind (must be the -from account)")
	id := fs.String("id", "", "rotate, revoke, withdraw, call: the identity ID (g1... or pq1...)")
	to := fs.String("to", "", "withdraw: recipient")
	amount := fs.Int64("amount", 0, "withdraw: amount in ugnot")
	realm := fs.String("realm", "", "call: realm to call")
	fn := fs.String("func", "", "call: function to call")
	digest := fs.String("digest", "", "call: Digest expression on -realm, e.g. 'DigestPost(\"{id}\", \"hi\", {deadline})'")
	payload := fs.String("payload", "", "call: the exact payload the message must carry")
	var extra multiFlag
	fs.Var(&extra, "args", "call: argument before the signature (repeatable; {id} and {deadline} are replaced)")
	fs.Parse(args)

	k, err := loadKey(*keyPath)
	if err != nil {
		return err
	}
	if n.from == "" {
		return errors.New("-from (gnokey key that submits the transaction) is required")
	}
	deadline, err := n.resolveDeadline()
	if err != nil {
		return err
	}
	cur := keyHash(k.pk) // -key is the current key (bind, register: the new key)
	dl := strconv.FormatInt(deadline, 10)

	var (
		reqs     []request
		pkg, fun string
		callArgs []string // arguments before the signatures
	)
	pkB64 := b64.EncodeToString(k.pk)
	switch cmd {
	case "bind":
		reqs = []request{{query: call(n.pqid, "DigestBind", q(*addr), q(k.param), q(pkB64), dl), key: k,
			want: want{action: "bind", id: *addr, keyID: cur, payload: keyPayload(k.param, k.pk)}}}
		pkg, fun, callArgs = n.pqid, "Bind", []string{k.param, pkB64, dl}
	case "register":
		sa := standaloneID(k.param, k.pk)
		reqs = []request{{query: call(n.pqid, "DigestRegister", q(k.param), q(pkB64), dl), key: k,
			want: want{action: "register", id: sa, keyID: cur, payload: keyPayload(k.param, k.pk)}}}
		pkg, fun, callArgs = n.pqid, "Register", []string{k.param, pkB64, dl}
		fmt.Fprintln(os.Stderr, "standalone ID:", sa)
	case "rotate":
		nk, err := loadKey(*newKeyPath)
		if err != nil {
			return fmt.Errorf("-new: %v", err)
		}
		newB64 := b64.EncodeToString(nk.pk)
		p := keyPayload(nk.param, nk.pk)
		reqs = []request{
			{query: call(n.pqid, "DigestRotate", q(*id), q(nk.param), q(newB64), dl), key: k,
				want: want{action: "rotate", id: *id, keyID: cur, payload: p}},
			{query: call(n.pqid, "DigestRotateNew", q(*id), q(nk.param), q(newB64), dl), key: nk,
				want: want{action: "rotate-new", id: *id, keyID: cur, payload: p}},
		}
		pkg, fun, callArgs = n.pqid, "Rotate", []string{*id, nk.param, newB64, dl}
	case "revoke":
		reqs = []request{{query: call(n.pqid, "DigestRevoke", q(*id), dl), key: k,
			want: want{action: "revoke", id: *id, keyID: cur, payload: []byte{}}}}
		pkg, fun, callArgs = n.pqid, "Revoke", []string{*id, dl}
	case "withdraw":
		amt := strconv.FormatInt(*amount, 10)
		reqs = []request{{query: call(n.vault, "DigestWithdraw", q(*id), q(*to), amt, dl), key: k,
			want: want{action: "authorize", caller: n.vault, id: *id, keyID: cur, payload: []byte("withdraw|" + *to + "|" + amt + "ugnot")}}}
		pkg, fun, callArgs = n.vault, "Withdraw", []string{*id, *to, amt, dl}
	case "call":
		if *realm == "" || *fn == "" || *digest == "" {
			return errors.New("call: -realm, -func and -digest are required")
		}
		if !hasFlag(args, "payload") {
			return errors.New("call: -payload is required: pqsign signs only the payload you name")
		}
		fill := strings.NewReplacer("{id}", *id, "{deadline}", dl).Replace
		reqs = []request{{query: *realm + "." + fill(*digest), key: k,
			want: want{action: "authorize", caller: *realm, id: *id, keyID: cur, payload: []byte(*payload)}}}
		pkg, fun = *realm, *fn
		for _, a := range extra {
			callArgs = append(callArgs, fill(a))
		}
	}
	if reqs[0].want.id == "" {
		return errors.New("the identity flag (-addr or -id) is required")
	}

	for _, r := range reqs {
		msgB64, err := qeval(n, r.query)
		if err != nil {
			return err
		}
		msg, err := b64.DecodeString(msgB64)
		if err != nil {
			return fmt.Errorf("realm returned non-base64 digest %q", msgB64)
		}
		m, err := parseMessage(msg)
		if err != nil {
			return err
		}
		fmt.Fprint(os.Stderr, m.describe())
		if err := m.check(n, r.want, deadline); err != nil {
			return err
		}
		sig, err := r.key.sign(msg)
		if err != nil {
			return err
		}
		callArgs = append(callArgs, b64.EncodeToString(sig))
	}

	argv := []string{"maketx", "call", "-pkgpath", pkg, "-func", fun}
	for _, a := range callArgs {
		argv = append(argv, "-args", a)
	}
	argv = append(argv, "-gas-fee", n.gasFee, "-gas-wanted", strconv.FormatInt(n.gasWanted, 10),
		"-broadcast", "-simulate", n.simulate, "-chainid", n.chainID, "-remote", n.remote)
	if n.home != "" {
		argv = append(argv, "-home", n.home)
	}
	if n.pwStdin {
		argv = append(argv, "-insecure-password-stdin")
	}
	argv = append(argv, n.from)

	if !n.broadcast {
		fmt.Println(shellJoin(append([]string{n.gnokey}, argv...)))
		return nil
	}
	c := exec.Command(n.gnokey, argv...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	return c.Run()
}

func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == "-"+name || a == "--"+name || strings.HasPrefix(a, "-"+name+"=") || strings.HasPrefix(a, "--"+name+"=") {
			return true
		}
	}
	return false
}

// check refuses a message that does not carry exactly what was asked for,
// so a wrong or hostile node cannot obtain a signature for another chain,
// registry, action, realm, identity, signing key, deadline, new key,
// recipient or amount. The epoch and the nonce are the only fields taken
// from the node unchecked: a wrong value only makes the signature useless.
func (m message) check(n netFlags, w want, deadline int64) error {
	switch {
	case m.chainID != n.chainID:
		return fmt.Errorf("refusing to sign: message is for chain %q, want %q", m.chainID, n.chainID)
	case m.realm != n.pqid:
		return fmt.Errorf("refusing to sign: message names registry %q, want %q", m.realm, n.pqid)
	case m.action != w.action:
		return fmt.Errorf("refusing to sign: message is for action %q, want %q", m.action, w.action)
	case m.caller != w.caller:
		return fmt.Errorf("refusing to sign: message names caller realm %q, want %q", m.caller, w.caller)
	case m.id != w.id:
		return fmt.Errorf("refusing to sign: message is for identity %q, want %q", m.id, w.id)
	case !bytes.Equal(m.keyID, w.keyID):
		return fmt.Errorf("refusing to sign: message names key %x, want %x", m.keyID, w.keyID)
	case m.deadline != deadline:
		return fmt.Errorf("refusing to sign: message has deadline %d, want %d", m.deadline, deadline)
	case !bytes.Equal(m.payload, w.payload):
		return fmt.Errorf("refusing to sign: payload %q is not the expected %q", m.payload, w.payload)
	}
	return nil
}

// resolveDeadline returns -deadline, or the node's height plus -ttl, after
// checking that it lies within maxDeadlineWindow blocks of that height.
func (n netFlags) resolveDeadline() (int64, error) {
	if n.deadline <= 0 && n.ttl <= 0 {
		return 0, errors.New("-ttl must be positive")
	}
	h, err := chainHeight(n.remote)
	if err != nil {
		return 0, fmt.Errorf("reading the chain height: %v", err)
	}
	d := n.deadline
	if d <= 0 {
		d = h + n.ttl
	}
	if err := checkWindow(d, h); err != nil {
		return 0, err
	}
	return d, nil
}

// chainHeight reads latest_block_height from the node's /status.
func chainHeight(remote string) (int64, error) {
	if !strings.Contains(remote, "://") {
		remote = "http://" + remote
	}
	cl := &http.Client{Timeout: 10 * time.Second}
	resp, err := cl.Get(strings.TrimSuffix(remote, "/") + "/status")
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	var st struct {
		Result struct {
			SyncInfo struct {
				Height string `json:"latest_block_height"`
			} `json:"sync_info"`
		} `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&st); err != nil {
		return 0, err
	}
	return strconv.ParseInt(st.Result.SyncInfo.Height, 10, 64)
}

// call formats a qeval expression; args are already Gno literals.
func call(pkg, fn string, args ...string) string {
	return pkg + "." + fn + "(" + strings.Join(args, ", ") + ")"
}

func q(s string) string { return strconv.Quote(s) }

var qevalString = regexp.MustCompile(`(?m)^data: \("([A-Za-z0-9+/=]*)" string\)\s*$`)

// qeval runs `gnokey query vm/qeval` and returns the string result.
func qeval(n netFlags, expr string) (string, error) {
	argv := []string{"query", "vm/qeval", "-remote", n.remote, "-data", expr}
	var out, errb bytes.Buffer
	c := exec.Command(n.gnokey, argv...)
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		return "", fmt.Errorf("qeval %s: %v\n%s%s", expr, err, out.String(), firstLines(errb.String(), 6))
	}
	m := qevalString.FindStringSubmatch(out.String())
	if m == nil {
		return "", fmt.Errorf("qeval %s: unexpected output:\n%s", expr, out.String())
	}
	return m[1], nil
}

// message is the decoded pqid/v3 message, for display and checks.
type message struct {
	chainID, realm, action, caller, id string
	epoch, nonce                       uint64
	keyID                              []byte // 32 bytes, SHA-256 of the current key
	deadline                           int64
	payload                            []byte
}

func parseMessage(b []byte) (message, error) {
	var m message
	r := bytes.NewReader(b)
	field := func() ([]byte, error) {
		var l uint32
		if err := binary.Read(r, binary.BigEndian, &l); err != nil {
			return nil, err
		}
		if int64(l) > int64(r.Len()) {
			return nil, io.ErrUnexpectedEOF
		}
		x := make([]byte, l)
		_, err := io.ReadFull(r, x)
		return x, err
	}
	var fields [5][]byte
	for i := range fields {
		f, err := field()
		if err != nil {
			return m, fmt.Errorf("malformed pqid message: %v", err)
		}
		fields[i] = f
	}
	var dl uint64
	if err := binary.Read(r, binary.BigEndian, &m.epoch); err != nil {
		return m, fmt.Errorf("malformed pqid message: %v", err)
	}
	m.keyID = make([]byte, 32)
	if _, err := io.ReadFull(r, m.keyID); err != nil {
		return m, fmt.Errorf("malformed pqid message: %v", err)
	}
	if err := binary.Read(r, binary.BigEndian, &m.nonce); err != nil {
		return m, fmt.Errorf("malformed pqid message: %v", err)
	}
	if err := binary.Read(r, binary.BigEndian, &dl); err != nil || dl > 1<<62 {
		return m, errors.New("malformed pqid message: bad deadline")
	}
	p, err := field()
	if err != nil || r.Len() != 0 {
		return m, errors.New("malformed pqid message: bad payload or trailing bytes")
	}
	m.chainID, m.realm, m.action, m.caller, m.id = string(fields[0]), string(fields[1]), string(fields[2]), string(fields[3]), string(fields[4])
	m.deadline = int64(dl)
	m.payload = p
	return m, nil
}

func (m message) describe() string {
	payload := strconv.Quote(string(m.payload))
	switch m.action {
	case "bind", "register", "rotate", "rotate-new":
		payload = fmt.Sprintf("%d bytes (parameter set and public key)", len(m.payload))
	}
	return fmt.Sprintf("signing pqid/v3 message:\n  chain:    %s\n  registry: %s\n  action:   %s\n  caller:   %s\n"+
		"  identity: %s\n  epoch:    %d\n  key ID:   %x\n  nonce:    %d\n  deadline: %d\n  payload:  %s\n",
		m.chainID, m.realm, m.action, m.caller, m.id, m.epoch, m.keyID, m.nonce, m.deadline, payload)
}

// keyPayload is lp(parameter set) || pk, the payload of bind, register and
// rotate.
func keyPayload(param string, pk []byte) []byte {
	var b bytes.Buffer
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(param)))
	b.Write(l[:])
	b.WriteString(param)
	b.Write(pk)
	return b.Bytes()
}

// keyHash is the key ID in signed messages: SHA-256(pk).
func keyHash(pk []byte) []byte {
	h := sha256.Sum256(pk)
	return h[:]
}

// standaloneID is "pq1" + hex(SHA-256(lp("sequoia/id") || keyPayload)), all
// 32 bytes, as in pqid; register checks that the realm derives the same.
func standaloneID(param string, pk []byte) string {
	var b bytes.Buffer
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len("sequoia/id")))
	b.Write(l[:])
	b.WriteString("sequoia/id")
	b.Write(keyPayload(param, pk))
	h := sha256.Sum256(b.Bytes())
	return "pq1" + hex.EncodeToString(h[:])
}

func paramID(name string) (slhdsa.ID, error) {
	switch name {
	case "SLH-DSA-SHA2-128s":
		return slhdsa.SHA2_128s, nil
	case "SLH-DSA-SHA2-128f":
		return slhdsa.SHA2_128f, nil
	}
	return 0, fmt.Errorf("unsupported parameter set %q", name)
}

func loadKey(path string) (*key, error) {
	if path == "" {
		return nil, errors.New("-key is required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var kf keyFile
	if err := json.Unmarshal(data, &kf); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	id, err := paramID(kf.Param)
	if err != nil {
		return nil, err
	}
	sk, err := b64.DecodeString(kf.SK)
	if err != nil {
		return nil, fmt.Errorf("%s: sk: %v", path, err)
	}
	k := &key{param: kf.Param, priv: slhdsa.PrivateKey{ID: id}}
	if err := k.priv.UnmarshalBinary(sk); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	k.pub = k.priv.PublicKey()
	k.pk, _ = k.pub.MarshalBinary()
	if kf.PK != b64.EncodeToString(k.pk) {
		return nil, fmt.Errorf("%s: public key does not match the private key", path)
	}
	return k, nil
}

// sign makes a randomized (hedged) SLH-DSA signature with context pqid/v3
// and checks it before returning.
func (k *key) sign(msg []byte) ([]byte, error) {
	sig, err := slhdsa.SignRandomized(&k.priv, rand.Reader, slhdsa.NewMessage(msg), []byte(sigContext))
	if err != nil {
		return nil, err
	}
	if !slhdsa.Verify(&k.pub, slhdsa.NewMessage(msg), sig, []byte(sigContext)) {
		return nil, errors.New("signature failed self-check")
	}
	return sig, nil
}

func shellJoin(argv []string) string {
	out := make([]string, len(argv))
	for i, a := range argv {
		if a != "" && strings.IndexFunc(a, func(r rune) bool {
			return !(r == '-' || r == '_' || r == '.' || r == '/' || r == ':' || r == '=' || r == '+' ||
				(r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'))
		}) < 0 {
			out[i] = a
			continue
		}
		out[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(out, " ")
}

func firstLines(s string, n int) string {
	lines := strings.SplitN(s, "\n", n+1)
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}
