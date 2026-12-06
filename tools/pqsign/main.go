// Command pqsign keeps an SLH-DSA key in a local file and signs pqid
// messages with it.
//
// It never builds a pqid message itself. For every action it asks the realm
// for the exact bytes to sign (DigestBind, DigestRotate, DigestRevoke, or
// pqvault's DigestWithdraw) with `gnokey query vm/qeval`, decodes the
// length-prefixed fields only to show them and to check that they name the
// expected action, address and chain, signs with CIRCL, and then prints the
// `gnokey maketx call` command, or runs it with -broadcast.
//
// Usage:
//
//	pqsign keygen   -out alice.key [-param SLH-DSA-SHA2-128s]
//	pqsign pubkey   -key alice.key
//	pqsign bind     -key alice.key -addr g1... -from <gnokey key>
//	pqsign rotate   -key alice.key -new alice2.key -addr g1... -from <gnokey key>
//	pqsign revoke   -key alice.key -addr g1... -from <gnokey key>
//	pqsign withdraw -key alice.key -owner g1... -to g1... -amount 1000 -from <gnokey key>
//	pqsign sign     -key alice.key -msg <base64 message from any Digest helper>
//
// Network flags (all actions except keygen, pubkey and sign): -remote,
// -chainid, -pqid, -vault, -gnokey, -home, -gas-wanted, -gas-fee, -simulate, -broadcast,
// -insecure-password-stdin.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/cloudflare/circl/sign/slhdsa"
)

const sigContext = "pqid/v1"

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
	case "bind", "rotate", "revoke", "withdraw":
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
	fmt.Fprintln(os.Stderr, "usage: pqsign keygen|pubkey|bind|rotate|revoke|withdraw|sign [flags]  (pqsign <cmd> -h for flags)")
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
	fmt.Printf("wrote %s\nparameter set: %s\npublic key:    %s\n", *out, *param, b64.EncodeToString(pk))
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
	fmt.Println(k.param, b64.EncodeToString(k.pk))
	return nil
}

// cmdSign signs a message obtained elsewhere (e.g. from DigestAuthorize of
// a third-party realm) and prints the base64 signature.
func cmdSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "key file")
	msgB64 := fs.String("msg", "", "base64 message returned by a pqid Digest helper")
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
	sig, err := k.sign(msg)
	if err != nil {
		return err
	}
	fmt.Println(b64.EncodeToString(sig))
	return nil
}

type netFlags struct {
	remote, chainID, pqid, vault, gnokey, home, from, gasFee, simulate string
	gasWanted                                                          int64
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
	fs.StringVar(&n.simulate, "simulate", "test", "gnokey -simulate mode: test, skip or only")
	fs.BoolVar(&n.broadcast, "broadcast", false, "run gnokey maketx call instead of printing it")
	fs.BoolVar(&n.pwStdin, "insecure-password-stdin", false, "pass -insecure-password-stdin to gnokey")
}

func cmdAction(cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	var n netFlags
	n.register(fs)
	keyPath := fs.String("key", "", "key file of the key that signs (for rotate and revoke: the CURRENT key)")
	newKeyPath := fs.String("new", "", "rotate: key file of the new key")
	addr := fs.String("addr", "", "bind, rotate, revoke: the address whose key is bound")
	owner := fs.String("owner", "", "withdraw: vault owner")
	to := fs.String("to", "", "withdraw: recipient")
	amount := fs.Int64("amount", 0, "withdraw: amount in ugnot")
	fs.Parse(args)

	k, err := loadKey(*keyPath)
	if err != nil {
		return err
	}
	if n.from == "" {
		return errors.New("-from (gnokey key that submits the transaction) is required")
	}

	var (
		want     expected // what the payload must carry
		query    string   // qeval expression returning the message
		pkg, fn  string
		callArgs []string // arguments before the signature
		action   = cmd
		subject  = *addr
	)
	switch cmd {
	case "bind":
		pkB64 := b64.EncodeToString(k.pk)
		want = expected{param: k.param, pk: k.pk}
		query = call(n.pqid, "DigestBind", *addr, k.param, pkB64)
		pkg, fn, callArgs = n.pqid, "Bind", []string{k.param, pkB64}
	case "rotate":
		nk, err := loadKey(*newKeyPath)
		if err != nil {
			return fmt.Errorf("-new: %v", err)
		}
		pkB64 := b64.EncodeToString(nk.pk)
		want = expected{param: nk.param, pk: nk.pk}
		query = call(n.pqid, "DigestRotate", *addr, nk.param, pkB64)
		pkg, fn, callArgs = n.pqid, "Rotate", []string{*addr, nk.param, pkB64}
	case "revoke":
		query = call(n.pqid, "DigestRevoke", *addr)
		pkg, fn, callArgs = n.pqid, "Revoke", []string{*addr}
	case "withdraw":
		amt := strconv.FormatInt(*amount, 10)
		want = expected{to: *to, amount: amt}
		query = fmt.Sprintf("%s.DigestWithdraw(%q, %q, %s)", n.vault, *owner, *to, amt)
		pkg, fn, callArgs = n.vault, "Withdraw", []string{*owner, *to, amt}
		action, subject = "authorize", *owner
	}
	if subject == "" {
		return errors.New("the address flag (-addr or -owner) is required")
	}

	msgB64, err := qeval(n, query)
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
	// Sanity checks on what we are about to sign. These read the realm's
	// encoding; they do not replace it.
	if m.action != action || m.addr != subject || m.chainID != n.chainID || m.realm != n.pqid {
		return fmt.Errorf("refusing to sign: message is for action %q, address %q, chain %q, registry %q",
			m.action, m.addr, m.chainID, m.realm)
	}
	if cmd == "withdraw" && m.caller != n.vault {
		return fmt.Errorf("refusing to sign: withdraw message names caller realm %q, want %q", m.caller, n.vault)
	}
	if err := checkPayload(cmd, m.payload, want); err != nil {
		return err
	}

	sig, err := k.sign(msg)
	if err != nil {
		return err
	}
	argv := []string{"maketx", "call", "-pkgpath", pkg, "-func", fn}
	for _, a := range append(callArgs, b64.EncodeToString(sig)) {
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

// call formats a qeval expression with string arguments.
func call(pkg, fn string, args ...string) string {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = strconv.Quote(a)
	}
	return pkg + "." + fn + "(" + strings.Join(q, ", ") + ")"
}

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

// message is the decoded pqid/v1 message, for display and sanity checks.
type message struct {
	chainID, realm, action, caller, addr string
	nonce                                uint64
	payload                              []byte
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
	if err := binary.Read(r, binary.BigEndian, &m.nonce); err != nil {
		return m, fmt.Errorf("malformed pqid message: %v", err)
	}
	p, err := field()
	if err != nil || r.Len() != 0 {
		return m, errors.New("malformed pqid message: bad payload or trailing bytes")
	}
	m.chainID, m.realm, m.action, m.caller, m.addr = string(fields[0]), string(fields[1]), string(fields[2]), string(fields[3]), string(fields[4])
	m.payload = p
	return m, nil
}

// expected is what the payload of a message must carry for a command.
type expected struct {
	param      string // bind, rotate: parameter set of the key being bound
	pk         []byte // bind, rotate: that key
	to, amount string // withdraw
}

// checkPayload refuses a message whose payload does not carry what the
// command asked for, so a wrong or hostile node cannot get a signature for
// another key, recipient or amount. For bind and rotate the payload is
// lp(parameter set) || public key; for withdraw it is pqvault's
// "withdraw|<to>|<amount>ugnot".
func checkPayload(cmd string, payload []byte, want expected) error {
	switch cmd {
	case "bind", "rotate":
		var b bytes.Buffer
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(want.param)))
		b.Write(l[:])
		b.WriteString(want.param)
		b.Write(want.pk)
		if !bytes.Equal(payload, b.Bytes()) {
			return errors.New("refusing to sign: payload does not carry the expected parameter set and public key")
		}
	case "withdraw":
		p := string(payload)
		if !strings.Contains(p, "|"+want.to+"|") || !strings.HasSuffix(p, "|"+want.amount+"ugnot") {
			return fmt.Errorf("refusing to sign: payload %q does not name recipient %s and amount %s", p, want.to, want.amount)
		}
	case "revoke":
		if len(payload) != 0 {
			return errors.New("refusing to sign: revoke payload is not empty")
		}
	}
	return nil
}

func (m message) describe() string {
	payload := strconv.Quote(string(m.payload))
	if m.action == "bind" || m.action == "rotate" {
		payload = fmt.Sprintf("%d bytes (parameter set and public key)", len(m.payload))
	}
	return fmt.Sprintf("signing pqid/v1 message:\n  chain:   %s\n  registry: %s\n  action:  %s\n  caller:  %s\n  address: %s\n  nonce:   %d\n  payload: %s\n",
		m.chainID, m.realm, m.action, m.caller, m.addr, m.nonce, payload)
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

// sign makes a randomized (hedged) SLH-DSA signature with context pqid/v1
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
