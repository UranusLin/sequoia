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
	"encoding/hex"
	"flag"
	"fmt"
	"go/format"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cloudflare/circl/sign/slhdsa"
)

const (
	context   = "pqid/v3"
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

// message is the pqid/v3 message (see r/pqid/message.gno):
// lp(chain) || lp(pqid) || lp(action) || lp(caller) || lp(id) || u64(epoch)
// || keyID[32] || u64(nonce) || u64(deadline) || lp(payload).
func message(chainID, pqidPath, action, caller, id string, epoch uint64, keyID []byte, nonce uint64, deadline int64, payload []byte) []byte {
	if len(keyID) != 32 {
		log.Fatalf("key ID of %d bytes", len(keyID))
	}
	var b bytes.Buffer
	lp(&b, []byte(chainID))
	lp(&b, []byte(pqidPath))
	lp(&b, []byte(action))
	lp(&b, []byte(caller))
	lp(&b, []byte(id))
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], epoch)
	b.Write(n[:])
	b.Write(keyID)
	binary.BigEndian.PutUint64(n[:], nonce)
	b.Write(n[:])
	binary.BigEndian.PutUint64(n[:], uint64(deadline))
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

// keyHash is the 32-byte key ID in signed messages: SHA-256(pk).
func keyHash(k *key) []byte {
	h := sha256.Sum256(k.pk)
	return h[:]
}

// standaloneID is "pq1" + hex(SHA-256(lp("sequoia/id") || lp(param) || pk)),
// all 32 bytes.
func standaloneID(k *key) string {
	var b bytes.Buffer
	lp(&b, []byte("sequoia/id"))
	b.Write(keyPayload(k))
	h := sha256.Sum256(b.Bytes())
	return "pq1" + hex.EncodeToString(h[:])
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
	if _, dup := g.out[name]; dup {
		log.Fatalf("duplicate fixture %s", name)
	}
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

// id resolves a test identity: a name in addrs, "sa:<key>" for the
// standalone ID of a key, or a literal ID.
func (g *gen) id(s string) string {
	if a, ok := addrs[s]; ok {
		return a
	}
	if len(s) > 3 && s[:3] == "sa:" {
		return standaloneID(g.keys[s[3:]])
	}
	return s
}

// msg builds a message whose key field is the key named keyName (the
// identity's current key, or the new key for bind and register).
func (g *gen) msg(action, caller, id string, epoch uint64, keyName string, nonce uint64, deadline int64, payload []byte) []byte {
	return message(g.chainID, g.pqidPath, action, caller, g.id(id), epoch, keyHash(g.keys[keyName]), nonce, deadline, payload)
}

// bind and register sign the creation message with the new key (epoch 0).
func (g *gen) bind(name, signer, addr string, deadline int64) {
	g.sign(name, signer, g.msg("bind", "", addr, 0, signer, 0, deadline, keyPayload(g.keys[signer])))
}

func (g *gen) register(name, signer string, deadline int64) {
	g.sign(name, signer, g.msg("register", "", "sa:"+signer, 0, signer, 0, deadline, keyPayload(g.keys[signer])))
}

// rotate writes <name> (current key, "rotate") and <name>_new (new key,
// "rotate-new"). Both name the current key (signer) and epoch.
func (g *gen) rotate(name, signer, id string, epoch, nonce uint64, deadline int64, newKey string) {
	p := keyPayload(g.keys[newKey])
	g.sign(name, signer, g.msg("rotate", "", id, epoch, signer, nonce, deadline, p))
	g.sign(name+"_new", newKey, g.msg("rotate-new", "", id, epoch, signer, nonce, deadline, p))
}

func (g *gen) revoke(name, signer, id string, epoch, nonce uint64, deadline int64) {
	g.sign(name, signer, g.msg("revoke", "", id, epoch, signer, nonce, deadline, nil))
}

// authorize signs with signer, naming signer as the current key.
func (g *gen) authorize(name, signer, caller, id string, epoch, nonce uint64, deadline int64, payload string) {
	g.sign(name, signer, g.msg("authorize", caller, id, epoch, signer, nonce, deadline, []byte(payload)))
}

// Deadlines of the fixtures. Tests set the block height explicitly.
const (
	dl      = 1000 // tests run below this height
	expired = 50   // tests show it accepted at height 50 and refused at 51
	// maxWindow is pqid.MaxDeadlineWindow; the *_far fixtures have a
	// deadline exactly that far above testHeight.
	maxWindow  = 28800
	testHeight = 100
	// lateDeadline is valid at testHeight + pqadmin.OfferWindow + 1, the
	// first height at which an offer made at testHeight has expired.
	lateDeadline = testHeight + 28800 + 50
)

func main() {
	root := flag.String("root", "../..", "repository root")
	ns := flag.String("ns", "slhgno", "namespace in gno.land/r/<ns>/...")
	chainID := flag.String("chainid", "dev", "chain ID the fixtures are signed for (gno test uses \"dev\")")
	flag.Parse()

	keys := map[string]*key{
		"k1": newKey("k1", param128),
		"k2": newKey("k2", param128),
		"k3": newKey("k3", param128),
		"k4": newKey("k4", param128),
		"k5": newKey("k5", param128),
		"kf": newKey("kf", param128f),
	}
	r := func(name string) string { return "gno.land/r/" + *ns + "/" + name }
	pqidPath := r("pqid")
	appX, appY := r("appx"), r("appy")
	newGen := func() *gen { return &gen{chainID: *chainID, pqidPath: pqidPath, keys: keys, out: map[string]fixture{}} }

	// r/pqid fixtures.
	g := newGen()
	g.bind("alice_bind", "k1", "alice", dl)
	g.bind("alice_bind_expired", "k1", "alice", expired)
	g.sign("alice_bind_wrong_chain", "k1", message("other-chain", pqidPath, "bind", "", addrs["alice"], 0, keyHash(keys["k1"]), 0, dl, keyPayload(keys["k1"])))
	g.sign("alice_bind_wrong_realm", "k1", message(*chainID, "gno.land/r/other/pqid", "bind", "", addrs["alice"], 0, keyHash(keys["k1"]), 0, dl, keyPayload(keys["k1"])))
	g.authorize("alice_x0", "k1", appX, "alice", 0, 0, dl, "hello")
	g.authorize("alice_y0", "k1", appY, "alice", 0, 0, dl, "hello")
	g.authorize("alice_x1_expired", "k1", appX, "alice", 0, 1, expired, "hello")
	g.rotate("alice_rotate", "k1", "alice", 0, 0, dl, "k3")
	g.rotate("alice_rotate_bob", "k1", "bob", 0, 0, dl, "k3") // the same rotation signed for another ID
	g.authorize("alice_x2_k1", "k1", appX, "alice", 1, 2, dl, "hello")
	g.authorize("alice_x2_k3", "k3", appX, "alice", 1, 2, dl, "hello")
	g.revoke("alice_revoke_k1", "k1", "alice", 1, 1, dl)
	g.revoke("alice_revoke", "k3", "alice", 1, 1, dl)
	g.bind("alice_rebind_k2", "k2", "alice", dl)
	g.bind("bob_bind", "k2", "bob", dl)
	g.bind("carol_bind", "k2", "carol", dl)
	g.authorize("bob_x0", "k2", appX, "bob", 0, 0, dl, "hello")
	// A deadline exactly MaxDeadlineWindow above the test height.
	g.authorize("bob_x1_far", "k2", appX, "bob", 0, 1, testHeight+maxWindow, "hello")
	g.bind("dave_bind", "kf", "dave", dl)
	g.authorize("dave_x0", "kf", appX, "dave", 0, 0, dl, "hello")
	// frank: rotate k1 -> k2 -> k1. frank_x0 is signed by k1 at epoch 0 and
	// never submitted; after rotating back, k1 is the key again but the
	// epoch is 2, so only frank_x0_e2 is accepted.
	g.bind("frank_bind", "k1", "frank", dl)
	g.authorize("frank_x0", "k1", appX, "frank", 0, 0, dl, "hello")
	g.rotate("frank_rotate", "k1", "frank", 0, 0, dl, "k2")
	g.rotate("frank_rotate_back", "k2", "frank", 1, 1, dl, "k1")
	g.authorize("frank_x0_e2", "k1", appX, "frank", 2, 0, dl, "hello")
	// Standalone identity of k4.
	g.register("k4_register", "k4", dl)
	g.register("k4_register_expired", "k4", expired)
	g.sign("k4_register_as_bind", "k4", g.msg("bind", "", "sa:k4", 0, "k4", 0, dl, keyPayload(keys["k4"])))
	g.authorize("k4_x0", "k4", appX, "sa:k4", 0, 0, dl, "hello")
	g.rotate("k4_rotate", "k4", "sa:k4", 0, 0, dl, "k5")
	g.authorize("k4_x1_k4", "k4", appX, "sa:k4", 1, 1, dl, "hello")
	g.authorize("k4_x1_k5", "k5", appX, "sa:k4", 1, 1, dl, "hello")
	g.revoke("k4_revoke", "k5", "sa:k4", 1, 1, dl)
	write(filepath.Join(*root, "r/pqid/fixtures_test.gno"), "pqid", *chainID, keys, g.out)

	// r/pqvault fixtures: Authorize is called by the vault realm.
	vault := r("pqvault")
	v := newGen()
	rcpt := addrs["recipient"]
	v.bind("erin_bind", "k1", "erin", dl)
	v.bind("frank_bind", "k3", "frank", dl)
	v.register("k4_register", "k4", dl)
	v.authorize("erin_w0", "k1", vault, "erin", 0, 0, dl, "withdraw|"+rcpt+"|300ugnot")
	v.rotate("erin_rotate", "k1", "erin", 0, 0, dl, "k2")
	v.authorize("erin_w1_k1", "k1", vault, "erin", 1, 1, dl, "withdraw|"+rcpt+"|100ugnot")
	v.authorize("erin_w1_k2", "k2", vault, "erin", 1, 1, dl, "withdraw|"+rcpt+"|100ugnot")
	v.authorize("k4_w0", "k4", vault, "sa:k4", 0, 0, dl, "withdraw|"+rcpt+"|50ugnot")
	write(filepath.Join(*root, "r/pqvault/fixtures_test.gno"), "pqvault", *chainID, keys, v.out)

	// r/pqnotary fixtures.
	notary := r("pqnotary")
	n := newGen()
	n.bind("erin_bind", "k1", "erin", dl)
	n.register("k4_register", "k4", dl)
	h1 := strings.Repeat("ab", 32)
	h2 := strings.Repeat("cd", 32)
	n.authorize("erin_a0", "k1", notary, "erin", 0, 0, dl, "attest|"+h1+"|draft | v1 *final* <b>x</b> [l](https://e.x)")
	n.authorize("erin_a1", "k1", notary, "erin", 0, 1, dl, "attest|"+h2+"|")
	n.authorize("k4_a0", "k4", notary, "sa:k4", 0, 0, dl, "attest|"+h1+"|seen")
	write(filepath.Join(*root, "r/pqnotary/fixtures_test.gno"), "pqnotary", *chainID, keys, n.out)

	// r/pqboard fixtures.
	board := r("pqboard")
	b := newGen()
	b.bind("erin_bind", "k1", "erin", dl)
	b.register("k4_register", "k4", dl)
	b.authorize("erin_p0", "k1", board, "erin", 0, 0, dl, "post|# hi <script>x</script> **pq** | col")
	b.authorize("erin_p1", "k1", board, "erin", 0, 1, dl, "post|second")
	b.authorize("k4_p0", "k4", board, "sa:k4", 0, 0, dl, "post|from a standalone identity")
	write(filepath.Join(*root, "r/pqboard/fixtures_test.gno"), "pqboard", *chainID, keys, b.out)

	// r/pqconfig fixtures (admin pattern via p/pqadmin, role "config"): erin
	// is the first admin and hands the role to k4's standalone identity. The
	// test realm also keeps a second Admin, role "operator", held by erin.
	config := r("pqconfig")
	c := newGen()
	k4 := standaloneID(keys["k4"])
	erin := addrs["erin"]
	c.bind("erin_bind", "k1", "erin", dl)
	c.register("k4_register", "k4", dl)
	c.authorize("erin_set0", "k1", config, "erin", 0, 0, dl, "admin|config|set-message|hello pq")
	c.authorize("erin_set0_for_p", "k1", "gno.land/p/"+*ns+"/pqadmin", "erin", 0, 0, dl, "admin|config|set-message|hello pq")
	c.authorize("erin_set0_for_appx", "k1", appX, "erin", 0, 0, dl, "admin|config|set-message|hello pq")
	c.authorize("k4_offer0", "k4", config, "sa:k4", 0, 0, dl, "admin-offer|config|"+k4)
	c.authorize("erin_offer1_ops", "k1", config, "erin", 0, 1, dl, "admin-offer|operator|"+k4)
	c.authorize("erin_offer1", "k1", config, "erin", 0, 1, dl, "admin-offer|config|"+k4)
	c.authorize("erin_offer2", "k1", config, "erin", 0, 2, dl, "admin-offer|config|"+k4)
	// Cancel and accept name the offer's sequence number: erin's first offer
	// to k4 is 1 (cancelled), her second is 2 (accepted). k4_accept0_offer1
	// is k4's acceptance signed while offer 1 was pending, refused for 2.
	c.authorize("k4_cancel0", "k4", config, "sa:k4", 0, 0, dl, "admin-cancel|config|"+k4+"|1")
	c.authorize("erin_cancel3", "k1", config, "erin", 0, 3, dl, "admin-cancel|config|"+k4+"|1")
	c.authorize("erin_offer4", "k1", config, "erin", 0, 4, dl, "admin-offer|config|"+k4)
	c.authorize("k4_accept0_offer1", "k4", config, "sa:k4", 0, 0, dl, "admin-accept|config|"+erin+"|1")
	c.authorize("k4_accept0_ops", "k4", config, "sa:k4", 0, 0, dl, "admin-accept|operator|"+erin+"|2")
	c.authorize("k4_accept0_from_frank", "k4", config, "sa:k4", 0, 0, dl, "admin-accept|config|"+addrs["frank"]+"|2")
	c.authorize("k4_accept0", "k4", config, "sa:k4", 0, 0, dl, "admin-accept|config|"+erin+"|2")
	c.authorize("erin_set5", "k1", config, "erin", 0, 5, dl, "admin|config|set-message|old admin")
	c.authorize("k4_set1", "k4", config, "sa:k4", 0, 1, dl, "admin|config|set-message|new *admin* <b>x</b> | [l](https://e.x)")
	// Offers bound to the offering key. k4 (admin now) offers the role to
	// erin (offer 3), then rotates k4 -> k5: erin's acceptance is refused.
	// k4 offers again with k5 (offer 4), which expires; then once more
	// (offer 5) and revokes: refused again.
	c.authorize("k4_offer2_erin", "k4", config, "sa:k4", 0, 2, dl, "admin-offer|config|"+erin)
	c.authorize("erin_accept5_offer3", "k1", config, "erin", 0, 5, dl, "admin-accept|config|"+k4+"|3")
	c.rotate("k4_rotate", "k4", "sa:k4", 0, 0, dl, "k5")
	c.authorize("k4_offer3_erin", "k5", config, "sa:k4", 1, 3, dl, "admin-offer|config|"+erin)
	c.authorize("erin_accept5_offer4", "k1", config, "erin", 0, 5, lateDeadline, "admin-accept|config|"+k4+"|4")
	c.authorize("k4_offer4_erin", "k5", config, "sa:k4", 1, 4, dl, "admin-offer|config|"+erin)
	c.revoke("k4_revoke", "k5", "sa:k4", 1, 1, dl)
	c.authorize("erin_accept5_offer5", "k1", config, "erin", 0, 5, dl, "admin-accept|config|"+k4+"|5")
	write(filepath.Join(*root, "r/pqconfig/fixtures_test.gno"), "pqconfig", *chainID, keys, c.out)

	// r/pqcouncil fixtures: council 0 = erin, frank, k4 (2 of 3); council 1
	// = erin, k4 (2 of 2); council 2 = erin, frank (1 of 2). Proposals: 0 by
	// erin and 1 by k4 in council 0; 2 by erin in council 1 with the same
	// text as 0; 3 by frank in council 2. Nonces count per identity across
	// proposals and approvals in this realm.
	councilPath := r("pqcouncil")
	m := newGen()
	text0 := "Adopt SLH-DSA | for the treasury *now*"
	m.bind("erin_bind", "k1", "erin", dl)
	m.bind("frank_bind", "k3", "frank", dl)
	m.register("k4_register", "k4", dl)
	m.authorize("erin_propose_c0", "k1", councilPath, "erin", 0, 0, dl, "propose|0|"+text0)
	m.authorize("k4_c0p0", "k4", councilPath, "sa:k4", 0, 0, dl, "approve|0|0|"+text0)
	m.authorize("frank_c0p0", "k3", councilPath, "frank", 0, 0, dl, "approve|0|0|"+text0)
	m.authorize("k4_propose_c0", "k4", councilPath, "sa:k4", 0, 1, dl, "propose|0|Second resolution")
	m.authorize("erin_c0p1", "k1", councilPath, "erin", 0, 1, dl, "approve|0|1|Second resolution")
	m.authorize("erin_propose_c1", "k1", councilPath, "erin", 0, 2, dl, "propose|1|"+text0)
	m.authorize("k4_c1p2", "k4", councilPath, "sa:k4", 0, 2, dl, "approve|1|2|"+text0)
	m.authorize("frank_propose_c2", "k3", councilPath, "frank", 0, 0, dl, "propose|2|Solo resolution")
	// A valid signature by frank for council 1, where he is not a member.
	m.authorize("frank_propose_c1", "k3", councilPath, "frank", 0, 0, dl, "propose|1|Solo resolution")
	write(filepath.Join(*root, "r/pqcouncil/fixtures_test.gno"), "pqcouncil", *chainID, keys, m.out)
}

func write(path, pkg, chainID string, keys map[string]*key, fx map[string]fixture) {
	b64 := base64.StdEncoding.EncodeToString
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "// Code generated by tools/fixturegen. DO NOT EDIT.\n\n")
	fmt.Fprintf(&buf, "// SLH-DSA signatures made with github.com/cloudflare/circl/sign/slhdsa\n")
	fmt.Fprintf(&buf, "// (deterministic keys and signing, context %q, chain ID %q).\n\n", context, chainID)
	fmt.Fprintf(&buf, "package %s\n\n", pkg)
	buf.WriteString(helpers)

	fmt.Fprintf(&buf, "var fxKeys = map[string]fxKey{\n")
	for _, name := range sortedKeys(keys) {
		k := keys[name]
		fmt.Fprintf(&buf, "%q: {param: %q, pk: %q, id: %q},\n", name, k.param, b64(k.pk), standaloneID(k))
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

// helpers is the fixture accessor code written into every fixture file.
const helpers = `import (
	"encoding/base64"
	"testing"
)

type fxKey struct {
	param string
	pk    string // base64
	id    string // standalone ID of this key
}

type fxSig struct {
	key string // name in fxKeys
	msg string // base64 of the signed pqid message
	sig string // base64 SLH-DSA signature
}

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("fixture is not base64: %v", err)
	}
	return b
}

func fx(t *testing.T, name string) fxSig {
	t.Helper()
	f, ok := fxSigs[name]
	if !ok {
		t.Fatalf("no fixture %q", name)
	}
	return f
}

// sigOf returns the signature of fixture name.
func sigOf(t *testing.T, name string) []byte { return unb64(t, fx(t, name).sig) }

// keyOf returns the parameter set and public key of key name.
func keyOf(t *testing.T, name string) (string, []byte) {
	t.Helper()
	k, ok := fxKeys[name]
	if !ok {
		t.Fatalf("no key %q", name)
	}
	return k.param, unb64(t, k.pk)
}

// expectDigest checks that a digest helper returned exactly the message the
// generator signed for fixture name.
func expectDigest(t *testing.T, got string, name string) {
	t.Helper()
	if want := fx(t, name).msg; got != want {
		t.Fatalf("digest for %s differs from the fixture message\n got: %s\nwant: %s", name, got, want)
	}
}

`

func sortedKeys(m map[string]*key) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
