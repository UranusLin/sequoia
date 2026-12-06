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
//	pqsign sign     -key alice.key -msg <base64 message> [-remote host:port] \
//	                [-expect-new-key <64 hex>] [-expect-revoke <ID>]
//	pqsign pow      -url <relayer or funder> -action register|fund -subject <pk base64 or ID>
//	pqsign verify   -param <set> -pk <base64> -msg <base64> -sig <base64>
//
// Before signing, every field of the message is printed in full, including
// the parameter set, public key and key ID of a key being bound or rotated
// to. The nonce and the epoch are cross-checked against the registry's read
// functions (NonceOf, RealmNonceOf, EpochOf, KeyOf) on the same node: that
// stops a node that lies in the Digest helper only, not one that lies
// everywhere; the deadline (default 100 blocks) is what bounds the damage.
// bind, register, rotate and revoke ask for confirmation on the terminal
// (-yes skips it, for scripts). sign works from an allow-list: authorize
// as it is; a registry action only if -expect-new-key names the SHA-256 of
// the key being bound (all 64 hex digits), or -expect-revoke names the
// identity being revoked; any other action is refused. pow refuses a
// challenge above 40 bits (the most a Sequoia service can ask for).
//
// In -digest and -args of call, {id} and {deadline} are replaced by the
// identity and the deadline; the signature is appended as the last -args.
// The deadline is -deadline, or the current height plus -ttl (default 100
// blocks), read from the node's /status. Either way it must be at most
// maxDeadlineWindow blocks after that height.
package main

import (
	"bufio"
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
	case "pow":
		err = cmdPow(args)
	case "verify":
		err = cmdVerify(args)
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
	fmt.Fprintln(os.Stderr, "usage: pqsign keygen|pubkey|bind|register|rotate|revoke|withdraw|call|sign|pow|verify [flags]  (pqsign <cmd> -h for flags)")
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
// signature. It shows every field, and checks that the message names the
// signing key, the -chainid and -pqid given, a deadline within the window
// above the node's current height, and the nonce and epoch the registry
// reports. A registry action (bind, register, rotate, rotate-new, revoke)
// is refused unless -expect-new-key names the SHA-256 of the key being
// bound (all 64 hex digits) or -expect-revoke names the identity: a bare
// "sign this" must not be enough to hand an identity to someone else.
func cmdSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "key file")
	msgB64 := fs.String("msg", "", "base64 message returned by a Digest helper")
	var n netFlags
	fs.StringVar(&n.remote, "remote", "127.0.0.1:26657", "node RPC address, for the current height and the registry reads")
	fs.StringVar(&n.chainID, "chainid", "dev", "chain ID the message must name")
	fs.StringVar(&n.pqid, "pqid", "gno.land/r/slhgno/pqid", "pqid realm path the message must name")
	fs.StringVar(&n.gnokey, "gnokey", "gnokey", "gnokey binary (for vm/qeval)")
	expectNew := fs.String("expect-new-key", "", "bind, register, rotate, rotate-new: SHA-256 of the public key being bound, 64 hex digits")
	expectRevoke := fs.String("expect-revoke", "", "revoke: the identity you mean to revoke, in full")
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
	h, err := chainHeight(n.remote)
	if err != nil {
		return fmt.Errorf("reading the chain height from %s: %v", n.remote, err)
	}
	if err := signChecks(m, n, k.pk, h, gnokeyReader(n), *expectNew, *expectRevoke); err != nil {
		return err
	}
	sig, err := k.sign(msg)
	if err != nil {
		return err
	}
	fmt.Println(b64.EncodeToString(sig))
	return nil
}

// signChecks is everything sign checks before signing a message obtained
// elsewhere: the expectation for registry actions, chain, registry, the
// signing key, the deadline window at height h, and the registry
// cross-check.
func signChecks(m message, n netFlags, pk []byte, h int64, reg registryReader, expectNew, expectRevoke string) error {
	if err := checkExpected(m, expectNew, expectRevoke); err != nil {
		return err
	}
	switch {
	case m.chainID != n.chainID:
		return fmt.Errorf("refusing to sign: message is for chain %q, want %q (-chainid)", m.chainID, n.chainID)
	case m.realm != n.pqid:
		return fmt.Errorf("refusing to sign: message names registry %q, want %q (-pqid)", m.realm, n.pqid)
	case m.action != "rotate-new" && !bytes.Equal(m.keyID, keyHash(pk)):
		return errors.New("refusing to sign: the message names another key")
	case m.action == "rotate-new":
		// Signed by the new key, which must be the one the payload binds.
		if _, newPk, err := splitKeyPayload(m.payload); err != nil || !bytes.Equal(newPk, pk) {
			return errors.New("refusing to sign: a rotate-new message is signed by the new key it names, and -key is another key")
		}
	}
	if err := checkWindow(m.deadline, h); err != nil {
		return err
	}
	return crossCheck(reg, n.pqid, m)
}

// preSign is what the action commands check for each fetched message: every
// field against the request, then the registry cross-check.
func preSign(m message, n netFlags, w want, deadline int64, reg registryReader) error {
	if err := m.check(n, w, deadline); err != nil {
		return err
	}
	return crossCheck(reg, n.pqid, m)
}

// confirmAction asks (through ask) before a registry action unless yes is
// set; other actions need no confirmation.
func confirmAction(cmd, action, id string, yes bool, ask func(prompt string) error) error {
	if !registryActions[action] || yes {
		return nil
	}
	return ask(fmt.Sprintf("Sign this %s of %s? Type yes: ", cmd, id))
}

// registryActions are the pqid actions that bind a key to an identity or
// end it. sign refuses them without an explicit expectation.
var registryActions = map[string]bool{"bind": true, "register": true, "rotate": true, "rotate-new": true, "revoke": true}

// checkExpected is an allow-list. sign handles authorize with no
// expectation flag; a known registry action only when the caller named what
// it does: the full SHA-256 of the key being bound, or the identity being
// revoked (comparing all 32 bytes matters: a short key ID can be ground).
// Any other action, including one a future registry might add, is refused:
// pqsign cannot tell what signing it would allow.
func checkExpected(m message, expectNew, expectRevoke string) error {
	switch {
	case m.action == "authorize":
		return nil
	case !registryActions[m.action]:
		return fmt.Errorf("refusing to sign: unknown action %q; sign handles authorize, and bind, register, rotate, rotate-new and revoke with their -expect flags", m.action)
	}
	if m.action == "revoke" {
		if expectRevoke == "" {
			return errors.New("refusing to sign a revoke: it ends identity " + m.id + " for good; pass -expect-revoke " + m.id + " if that is what you mean")
		}
		if expectRevoke != m.id {
			return fmt.Errorf("refusing to sign: the message revokes %s, not %s", m.id, expectRevoke)
		}
		return nil
	}
	param, pk, err := splitKeyPayload(m.payload)
	if err != nil {
		return err
	}
	got := hex.EncodeToString(keyHash(pk))
	if expectNew == "" {
		return fmt.Errorf("refusing to sign a %s: it binds the %s key %s (SHA-256 %s) to identity %s; pass -expect-new-key %s if that is the key you mean",
			m.action, param, b64.EncodeToString(pk), got, m.id, got)
	}
	if len(expectNew) != 64 {
		return errors.New("-expect-new-key must be the full SHA-256 of the public key, 64 hex digits (a short key ID can be ground to look alike)")
	}
	if !strings.EqualFold(expectNew, got) {
		return fmt.Errorf("refusing to sign: the message binds key %s, not the expected %s", got, strings.ToLower(expectNew))
	}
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
	broadcast, pwStdin, yes                                            bool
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
	fs.BoolVar(&n.yes, "yes", false, "bind, register, rotate, revoke: sign without asking for confirmation on the terminal")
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

	type fetched struct {
		msg []byte
		key *key
	}
	var msgs []fetched
	for _, r := range reqs {
		msgB64, err := qevalString(n, r.query)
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
		if err := preSign(m, n, r.want, deadline, gnokeyReader(n)); err != nil {
			return err
		}
		msgs = append(msgs, fetched{msg, r.key})
	}
	if err := confirmAction(cmd, reqs[0].want.action, reqs[0].want.id, n.yes, confirm); err != nil {
		return err
	}
	for _, f := range msgs {
		sig, err := f.key.sign(f.msg)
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
// recipient or amount. The epoch and the nonce are checked separately,
// against the registry's read functions (crossCheck).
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

// qeval runs `gnokey query vm/qeval` and returns its result lines, the
// text after "data: ", e.g. `("abc" string)` or `(7 uint64)`, one line per
// returned value.
func qeval(n netFlags, expr string) ([]string, error) {
	argv := []string{"query", "vm/qeval", "-remote", n.remote, "-data", expr}
	var out, errb bytes.Buffer
	c := exec.Command(n.gnokey, argv...)
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		return nil, fmt.Errorf("qeval %s: %v\n%s%s", expr, err, out.String(), firstLines(errb.String(), 6))
	}
	vals, err := qevalLines(out.String())
	if err != nil {
		return nil, fmt.Errorf("qeval %s: %v", expr, err)
	}
	return vals, nil
}

// qevalLines extracts the result lines from gnokey's output: the line
// starting "data: " and the lines after it.
func qevalLines(out string) ([]string, error) {
	i := strings.Index(out, "data: ")
	if i < 0 {
		return nil, fmt.Errorf("unexpected output:\n%s", out)
	}
	var vals []string
	for _, l := range strings.Split(out[i+len("data: "):], "\n") {
		if l = strings.TrimSpace(l); l != "" {
			vals = append(vals, l)
		}
	}
	return vals, nil
}

var reQevalValue = regexp.MustCompile(`^\((.*) ([a-z0-9]+)\)$`)

// qevalValue parses one result line `(<value> <type>)`. A string is
// unquoted; Gno v1.8.1 prints a string that was never assigned as
// `( string)`, which is "" here.
func qevalValue(line, typ string) (string, error) {
	if line == "( "+typ+")" {
		return "", nil
	}
	m := reQevalValue.FindStringSubmatch(line)
	if m == nil || m[2] != typ {
		return "", fmt.Errorf("want a %s result, got %q", typ, line)
	}
	if typ == "string" {
		return strconv.Unquote(m[1])
	}
	return m[1], nil
}

// qevalString returns the single string result of expr.
func qevalString(n netFlags, expr string) (string, error) {
	vals, err := qeval(n, expr)
	if err != nil {
		return "", err
	}
	if len(vals) != 1 {
		return "", fmt.Errorf("qeval %s: want one result, got %d", expr, len(vals))
	}
	v, err := qevalValue(vals[0], "string")
	if err != nil {
		return "", fmt.Errorf("qeval %s: %v", expr, err)
	}
	return v, nil
}

// registryReader evaluates a read-only expression on the node.
type registryReader func(expr string) ([]string, error)

func gnokeyReader(n netFlags) registryReader {
	return func(expr string) ([]string, error) { return qeval(n, expr) }
}

func readUint(r registryReader, expr string) (uint64, error) {
	vals, err := r(expr)
	if err != nil {
		return 0, err
	}
	if len(vals) != 1 {
		return 0, fmt.Errorf("%s: want one result, got %d", expr, len(vals))
	}
	v, err := qevalValue(vals[0], "uint64")
	if err != nil {
		return 0, fmt.Errorf("%s: %v", expr, err)
	}
	return strconv.ParseUint(v, 10, 64)
}

// crossCheck compares the epoch, nonce and key a Digest helper put in the
// message with what the registry's read functions report: for bind and
// register an unused ID at epoch 0 and nonce 0; for rotate, rotate-new and
// revoke EpochOf and NonceOf; for authorize EpochOf, RealmNonceOf for the
// caller realm, and KeyOf. A node that returns a future nonce in a Digest
// helper would get a signature that only becomes usable later; this refuses
// it. It is the same node, so a node that lies consistently is not caught:
// the deadline bounds how long such a signature lives.
func crossCheck(r registryReader, pqidPath string, m message) error {
	id := strconv.Quote(m.id)
	switch m.action {
	case "bind", "register":
		if m.epoch != 0 || m.nonce != 0 {
			return fmt.Errorf("refusing to sign: a %s message has epoch 0 and nonce 0, got %d and %d", m.action, m.epoch, m.nonce)
		}
		vals, err := r(pqidPath + ".Status(" + id + ")")
		if err != nil {
			return err
		}
		if len(vals) != 1 {
			return errors.New("Status: want one result")
		}
		st, err := qevalValue(vals[0], "string")
		if err != nil {
			return err
		}
		if st != "none" {
			return fmt.Errorf("refusing to sign: the registry reports %s as %q, not a new identity", m.id, st)
		}
		return nil
	}
	epoch, err := readUint(r, pqidPath+".EpochOf("+id+")")
	if err != nil {
		return err
	}
	if m.epoch != epoch {
		return fmt.Errorf("refusing to sign: message names epoch %d, the registry's EpochOf says %d", m.epoch, epoch)
	}
	var nonce uint64
	var what string
	if m.action == "authorize" {
		what = "RealmNonceOf(" + id + ", " + strconv.Quote(m.caller) + ")"
	} else {
		what = "NonceOf(" + id + ")"
	}
	if nonce, err = readUint(r, pqidPath+"."+what); err != nil {
		return err
	}
	if m.nonce != nonce {
		return fmt.Errorf("refusing to sign: message names nonce %d, the registry's %s says %d", m.nonce, what, nonce)
	}
	vals, err := r(pqidPath + ".KeyOf(" + id + ")")
	if err != nil {
		return err
	}
	if len(vals) != 2 {
		return errors.New("KeyOf: want two results")
	}
	pkB64, err := qevalValue(vals[1], "string")
	if err != nil {
		return err
	}
	pk, err := b64.DecodeString(pkB64)
	if err != nil || !bytes.Equal(keyHash(pk), m.keyID) {
		return fmt.Errorf("refusing to sign: message names key %x, the registry's KeyOf names another", m.keyID)
	}
	return nil
}

// confirm asks on the terminal (not stdin, which carries gnokey's password
// in scripts) and fails unless the answer is "yes".
func confirm(prompt string) error {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errors.New("no terminal to confirm on; read the message above and pass -yes to sign it")
	}
	defer tty.Close()
	fmt.Fprint(tty, prompt)
	line, _ := bufio.NewReader(tty).ReadString('\n')
	if strings.TrimSpace(line) != "yes" {
		return errors.New("not confirmed; nothing was signed")
	}
	return nil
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

// describe prints every field in full. For bind, register, rotate and
// rotate-new it decodes the payload: the parameter set, the public key
// (base64) and its SHA-256, the key the identity is about to be bound to.
func (m message) describe() string {
	var b strings.Builder
	fmt.Fprintf(&b, "signing pqid/v3 message (every field, in full):\n  chain:    %s\n  registry: %s\n  action:   %s\n  caller:   %s\n"+
		"  identity: %s\n  epoch:    %d\n  key:      %x (SHA-256 of the identity's current key; key ID %x)\n  nonce:    %d\n  deadline: %d\n",
		m.chainID, m.realm, m.action, m.caller, m.id, m.epoch, m.keyID, m.keyID[:8], m.nonce, m.deadline)
	switch m.action {
	case "bind", "register", "rotate", "rotate-new":
		param, pk, err := splitKeyPayload(m.payload)
		if err != nil {
			fmt.Fprintf(&b, "  payload:  MALFORMED key payload (%v): %x\n", err, m.payload)
			break
		}
		h := keyHash(pk)
		verb := "binds"
		if m.action == "rotate" || m.action == "rotate-new" {
			verb = "rotates the identity to"
		}
		fmt.Fprintf(&b, "  payload:  %s this key:\n    parameter set: %s\n    public key:    %s\n    SHA-256:       %x\n    key ID:        %x\n",
			verb, param, b64.EncodeToString(pk), h, h[:8])
	case "revoke":
		fmt.Fprintf(&b, "  payload:  (empty) REVOKES identity %s for good\n", m.id)
	default:
		fmt.Fprintf(&b, "  payload:  %s\n", strconv.Quote(string(m.payload)))
	}
	return b.String()
}

// splitKeyPayload decodes lp(parameter set) || pk.
func splitKeyPayload(p []byte) (string, []byte, error) {
	if len(p) < 4 {
		return "", nil, errors.New("key payload too short")
	}
	l := binary.BigEndian.Uint32(p)
	if uint64(len(p)) != 4+uint64(l)+32 {
		return "", nil, errors.New("key payload is not lp(parameter set) || 32-byte key")
	}
	return string(p[4 : 4+l]), p[4+l:], nil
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

// cmdPow asks a relayer (action register, subject = base64 public key) or
// the demo funder (action fund, subject = pq1 ID) for a proof-of-work
// challenge, solves it, and prints the "pow" object to send with the
// request: {"challenge": ..., "nonce": "..."}. See docs/relayer.md.
func cmdPow(args []string) error {
	fs := flag.NewFlagSet("pow", flag.ExitOnError)
	url := fs.String("url", "http://127.0.0.1:8090", "relayer or funder base URL")
	action := fs.String("action", "register", "register (relayer) or fund (funder)")
	subject := fs.String("subject", "", "register: the base64 public key; fund: the pq1 identity")
	fs.Parse(args)
	if *subject == "" {
		return errors.New("pow: -subject is required")
	}
	body, _ := json.Marshal(map[string]string{"action": *action, "subject": *subject})
	cl := &http.Client{Timeout: 15 * time.Second}
	resp, err := cl.Post(strings.TrimSuffix(*url, "/")+"/v1/challenge", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var ch struct {
		Challenge string `json:"challenge"`
		Error     string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&ch); err != nil {
		return fmt.Errorf("pow: challenge: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("pow: challenge: HTTP %d: %s", resp.StatusCode, ch.Error)
	}
	tok, err := b64.DecodeString(ch.Challenge)
	if err != nil || len(tok) < 3 {
		return errors.New("pow: malformed challenge")
	}
	if err := checkDifficulty(int(tok[2])); err != nil {
		return err
	}
	t0 := time.Now()
	nonce := solvePow(tok, int(tok[2]))
	fmt.Fprintf(os.Stderr, "pow: difficulty %d bits, nonce %d, %s\n", tok[2], nonce, time.Since(t0).Round(time.Millisecond))
	out, _ := json.Marshal(map[string]string{"challenge": ch.Challenge, "nonce": strconv.FormatUint(nonce, 10)})
	fmt.Println(string(out))
	return nil
}

// maxPowBits is the highest difficulty a relayer or funder can be set to
// (guard.MaxDifficulty in relayer/internal/guard; this module does not
// import it, so a test pins the value). 2^40 hashes is hours even in Go, so
// a service asking for more is broken or hostile: refuse instead of hashing
// forever.
const maxPowBits = 40

func checkDifficulty(bits int) error {
	if bits < 1 || bits > maxPowBits {
		return fmt.Errorf("pow: the service asks for %d bits of proof of work; refusing anything outside 1-%d (no Sequoia service can be set above %d)", bits, maxPowBits, maxPowBits)
	}
	return nil
}

// solvePow returns the first nonce such that SHA-256(token || u64be(nonce))
// starts with at least bits zero bits.
func solvePow(token []byte, bits int) uint64 {
	buf := make([]byte, len(token)+8)
	copy(buf, token)
	for nonce := uint64(0); ; nonce++ {
		binary.BigEndian.PutUint64(buf[len(token):], nonce)
		if leadingZeroBits(sha256.Sum256(buf)) >= bits {
			return nonce
		}
	}
}

func leadingZeroBits(h [32]byte) int {
	n := 0
	for _, c := range h {
		if c == 0 {
			n += 8
			continue
		}
		for c&0x80 == 0 {
			n++
			c <<= 1
		}
		break
	}
	return n
}

// cmdVerify checks an SLH-DSA signature (context pqid/v3) over a message,
// for re-verifying a past authorisation: the message from a realm's
// rebuild helper (pqboard.PostMessage, pqid.AuthorizedMessage), the key
// from pqid.KeyAt, the signature from the transaction.
func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	param := fs.String("param", "SLH-DSA-SHA2-128s", "parameter set")
	pkB64 := fs.String("pk", "", "base64 public key")
	msgB64 := fs.String("msg", "", "base64 message")
	sigB64 := fs.String("sig", "", "base64 signature")
	fs.Parse(args)
	id, err := paramID(*param)
	if err != nil {
		return err
	}
	pk, err1 := b64.DecodeString(*pkB64)
	msg, err2 := b64.DecodeString(*msgB64)
	sig, err3 := b64.DecodeString(*sigB64)
	if err := errors.Join(err1, err2, err3); err != nil {
		return fmt.Errorf("verify: %v", err)
	}
	pub := slhdsa.PublicKey{ID: id}
	if err := pub.UnmarshalBinary(pk); err != nil {
		return fmt.Errorf("verify: public key: %v", err)
	}
	if m, err := parseMessage(msg); err == nil {
		fmt.Fprint(os.Stderr, m.describe())
	}
	if !slhdsa.Verify(&pub, slhdsa.NewMessage(msg), sig, []byte(sigContext)) {
		fmt.Println("INVALID")
		return errors.New("the signature does not verify")
	}
	fmt.Println("VALID")
	return nil
}
