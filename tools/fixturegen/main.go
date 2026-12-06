// Command fixturegen writes the signed test fixtures used by r/pqid and
// r/pqvault. Gno cannot sign, so every signature in those tests is made here
// with github.com/cloudflare/circl/sign/slhdsa.
//
// The message encoding below is a second, independent implementation of the
// one in r/pqid/message.gno. Each fixture records the message bytes, and the
// realm tests check that the realm encodes exactly the same bytes, so the two
// implementations are tested against each other.
//
// Keys come from a fixed SHA-256 counter stream and signing is
// deterministic, so the output is identical on every run.
//
// Usage (from this directory):
//
//	go run . -root ../..                  # namespace slhgno, chain ID "dev"
//	go run . -root ../.. -ns myname       # after renaming the namespace
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"flag"
	"fmt"
	"go/format"
	"log"
	"os"
	"path/filepath"
	"sort"

	"github.com/cloudflare/circl/sign/slhdsa"
)

const (
	context   = "pqid/v1"
	param128  = "SLH-DSA-SHA2-128s"
	param128f = "SLH-DSA-SHA2-128f"
)

// Test addresses: testutils.TestAddress(name) from gno.land/p/nt/testutils/v0.
var addrs = map[string]string{
	"alice":     "g1v9kxjcm9ta047h6lta047h6lta047h6lzd40gh",
	"bob":       "g1vfhkyh6lta047h6lta047h6lta047h6l03vdhu",
	"carol":     "g1vdshymmvta047h6lta047h6lta047h6l2asz94",
	"dave":      "g1v3shve2lta047h6lta047h6lta047h6lel7d9l",
	"erin":      "g1v4exjmjlta047h6lta047h6lta047h6lv8sj8d",
	"frank":     "g1veexzmntta047h6lta047h6lta047h6lthxxu5",
	"recipient": "g1wfjkx6tsd9jkuazlta047h6lta047h6lu0zqma",
}

type stream struct {
	label   string
	counter uint64
	buf     []byte
}

func (s *stream) Read(p []byte) (int, error) {
	for len(s.buf) < len(p) {
		var c [8]byte
		binary.BigEndian.PutUint64(c[:], s.counter)
		s.counter++
		h := sha256.Sum256(append([]byte(s.label), c[:]...))
		s.buf = append(s.buf, h[:]...)
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

type key struct {
	param string
	pub   slhdsa.PublicKey
	priv  slhdsa.PrivateKey
	pk    []byte
}

func newKey(name, param string) *key {
	id := slhdsa.SHA2_128s
	if param == param128f {
		id = slhdsa.SHA2_128f
	}
	pub, priv, err := slhdsa.GenerateKey(&stream{label: "slh-gno fixture key " + name}, id)
	if err != nil {
		log.Fatal(err)
	}
	pk, err := pub.MarshalBinary()
	if err != nil {
		log.Fatal(err)
	}
	return &key{param: param, pub: pub, priv: priv, pk: pk}
}

func lp(b *bytes.Buffer, x []byte) {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(x)))
	b.Write(l[:])
	b.Write(x)
}

// message is the pqid/v1 message (see r/pqid/message.gno).
func message(chainID, pqidPath, action, caller, addr string, nonce uint64, payload []byte) []byte {
	var b bytes.Buffer
	lp(&b, []byte(chainID))
	lp(&b, []byte(pqidPath))
	lp(&b, []byte(action))
	lp(&b, []byte(caller))
	lp(&b, []byte(addr))
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], nonce)
	b.Write(n[:])
	lp(&b, payload)
	return b.Bytes()
}

func keyPayload(k *key) []byte {
	var b bytes.Buffer
	lp(&b, []byte(k.param))
	b.Write(k.pk)
	return b.Bytes()
}

type fixture struct {
	key string
	msg []byte
	sig []byte
}

type gen struct {
	chainID  string
	pqidPath string
	keys     map[string]*key
	out      map[string]fixture
}

func (g *gen) sign(name, keyName string, msg []byte) {
	k := g.keys[keyName]
	sig, err := slhdsa.SignDeterministic(&k.priv, slhdsa.NewMessage(msg), []byte(context))
	if err != nil {
		log.Fatal(err)
	}
	if !slhdsa.Verify(&k.pub, slhdsa.NewMessage(msg), sig, []byte(context)) {
		log.Fatalf("%s: circl rejected its own signature", name)
	}
	g.out[name] = fixture{key: keyName, msg: msg, sig: sig}
}

// bind, rotate, revoke and authorize sign the standard message on g's chain
// and pqid path.
func (g *gen) bind(name, signer, addr string) {
	g.sign(name, signer, message(g.chainID, g.pqidPath, "bind", "", addrs[addr], 0, keyPayload(g.keys[signer])))
}

func (g *gen) rotate(name, signer, addr string, nonce uint64, newKey string) {
	g.sign(name, signer, message(g.chainID, g.pqidPath, "rotate", "", addrs[addr], nonce, keyPayload(g.keys[newKey])))
}

func (g *gen) revoke(name, signer, addr string, nonce uint64) {
	g.sign(name, signer, message(g.chainID, g.pqidPath, "revoke", "", addrs[addr], nonce, nil))
}

func (g *gen) authorize(name, signer, caller, addr string, nonce uint64, payload string) {
	g.sign(name, signer, message(g.chainID, g.pqidPath, "authorize", caller, addrs[addr], nonce, []byte(payload)))
}

func main() {
	root := flag.String("root", "../..", "repository root")
	ns := flag.String("ns", "slhgno", "namespace in gno.land/r/<ns>/...")
	chainID := flag.String("chainid", "dev", "chain ID the fixtures are signed for (gno test uses \"dev\")")
	flag.Parse()

	keys := map[string]*key{
		"k1": newKey("k1", param128),
		"k2": newKey("k2", param128),
		"k3": newKey("k3", param128),
		"kf": newKey("kf", param128f),
	}
	pqidPath := "gno.land/r/" + *ns + "/pqid"
	appX := "gno.land/r/" + *ns + "/appx"
	vault := "gno.land/r/" + *ns + "/pqvault"

	// r/pqid fixtures.
	g := &gen{chainID: *chainID, pqidPath: pqidPath, keys: keys, out: map[string]fixture{}}
	g.bind("alice_bind", "k1", "alice")
	g.sign("alice_bind_wrong_chain", "k1", message("other-chain", pqidPath, "bind", "", addrs["alice"], 0, keyPayload(keys["k1"])))
	g.sign("alice_bind_wrong_realm", "k1", message(*chainID, "gno.land/r/other/pqid", "bind", "", addrs["alice"], 0, keyPayload(keys["k1"])))
	g.authorize("alice_auth_0", "k1", appX, "alice", 0, "hello")
	g.rotate("alice_rotate_1", "k1", "alice", 1, "k3")
	g.authorize("alice_auth_2_k1", "k1", appX, "alice", 2, "hello")
	g.authorize("alice_auth_2_k3", "k3", appX, "alice", 2, "hello")
	g.revoke("alice_revoke_3_k1", "k1", "alice", 3)
	g.revoke("alice_revoke_3", "k3", "alice", 3)
	g.bind("alice_rebind_k2", "k2", "alice")
	g.bind("bob_bind", "k2", "bob")
	g.bind("carol_bind", "k2", "carol")
	g.authorize("bob_auth_0", "k2", appX, "bob", 0, "hello")
	g.bind("dave_bind", "kf", "dave")
	g.authorize("dave_auth_0", "kf", appX, "dave", 0, "hello")
	write(filepath.Join(*root, "r/pqid/fixtures_test.gno"), "pqid", *chainID, keys, g.out)

	// r/pqvault fixtures: Authorize is called by the vault realm.
	v := &gen{chainID: *chainID, pqidPath: pqidPath, keys: keys, out: map[string]fixture{}}
	rcpt := addrs["recipient"]
	v.bind("erin_bind", "k1", "erin")
	v.bind("frank_bind", "k3", "frank")
	v.authorize("erin_withdraw_0", "k1", vault, "erin", 0, "withdraw|"+rcpt+"|300ugnot")
	v.rotate("erin_rotate_1", "k1", "erin", 1, "k2")
	v.authorize("erin_withdraw_2_k1", "k1", vault, "erin", 2, "withdraw|"+rcpt+"|100ugnot")
	v.authorize("erin_withdraw_2_k2", "k2", vault, "erin", 2, "withdraw|"+rcpt+"|100ugnot")
	write(filepath.Join(*root, "r/pqvault/fixtures_test.gno"), "pqvault", *chainID, keys, v.out)
}

func write(path, pkg, chainID string, keys map[string]*key, fx map[string]fixture) {
	b64 := base64.StdEncoding.EncodeToString
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "// Code generated by tools/fixturegen. DO NOT EDIT.\n\n")
	fmt.Fprintf(&buf, "// SLH-DSA signatures made with github.com/cloudflare/circl/sign/slhdsa\n")
	fmt.Fprintf(&buf, "// (deterministic keys and signing, context %q, chain ID %q).\n\n", context, chainID)
	fmt.Fprintf(&buf, "package %s\n\n", pkg)

	fmt.Fprintf(&buf, "var fxKeys = map[string]fxKey{\n")
	for _, name := range sortedKeys(keys) {
		k := keys[name]
		fmt.Fprintf(&buf, "%q: {param: %q, pk: %q},\n", name, k.param, b64(k.pk))
	}
	fmt.Fprintf(&buf, "}\n\n")

	fmt.Fprintf(&buf, "var fxSigs = map[string]fxSig{\n")
	names := make([]string, 0, len(fx))
	for n := range fx {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		f := fx[n]
		fmt.Fprintf(&buf, "%q: {\nkey: %q,\nmsg: %q,\nsig: %q,\n},\n", n, f.key, b64(f.msg), b64(f.sig))
	}
	fmt.Fprintf(&buf, "}\n")

	src, err := format.Source(buf.Bytes())
	if err != nil {
		log.Fatalf("format: %v", err)
	}
	if err := os.WriteFile(path, src, 0o644); err != nil {
		log.Fatal(err)
	}
	log.Printf("wrote %d fixtures to %s", len(fx), path)
}

func sortedKeys(m map[string]*key) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
