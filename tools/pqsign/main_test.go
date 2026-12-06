package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// sample has the same layout as TestEncodeMessage in r/pqid/pqid_test.gno.
var sample = []byte("\x00\x00\x00\x03dev" +
	"\x00\x00\x00\x12gno.land/r/ns/pqid" +
	"\x00\x00\x00\x03act" +
	"\x00\x00\x00\x0cgno.land/r/x" +
	"\x00\x00\x00\x03g1a" +
	"\x21\x22\x23\x24\x25\x26\x27\x28" +
	strings.Repeat("K", 32) +
	"\x01\x02\x03\x04\x05\x06\x07\x08" +
	"\x00\x00\x00\x00\x00\x00\x03\xe8" +
	"\x00\x00\x00\x03p|q")

func TestParseMessage(t *testing.T) {
	m, err := parseMessage(sample)
	if err != nil {
		t.Fatal(err)
	}
	if m.chainID != "dev" || m.realm != "gno.land/r/ns/pqid" || m.action != "act" || m.caller != "gno.land/r/x" ||
		m.id != "g1a" || m.epoch != 0x2122232425262728 || string(m.keyID) != strings.Repeat("K", 32) ||
		m.nonce != 0x0102030405060708 || m.deadline != 1000 || string(m.payload) != "p|q" {
		t.Fatalf("parsed %+v", m)
	}
	for _, bad := range [][]byte{sample[:len(sample)-1], append(append([]byte{}, sample...), 0), sample[:10], nil} {
		if _, err := parseMessage(bad); err == nil {
			t.Errorf("accepted malformed message of %d bytes", len(bad))
		}
	}
}

// TestCheck: each field that differs from the request is a refusal.
func TestCheck(t *testing.T) {
	n := netFlags{chainID: "dev", pqid: "gno.land/r/ns/pqid"}
	w := want{action: "act", caller: "gno.land/r/x", id: "g1a", keyID: []byte(strings.Repeat("K", 32)), payload: []byte("p|q")}
	m, _ := parseMessage(sample)
	if err := m.check(n, w, 1000); err != nil {
		t.Fatal(err)
	}
	refusals := map[string]func() error{
		"chain":    func() error { n2 := n; n2.chainID = "other"; return m.check(n2, w, 1000) },
		"registry": func() error { n2 := n; n2.pqid = "gno.land/r/evil/pqid"; return m.check(n2, w, 1000) },
		"action":   func() error { w2 := w; w2.action = "revoke"; return m.check(n, w2, 1000) },
		"caller":   func() error { w2 := w; w2.caller = "gno.land/r/y"; return m.check(n, w2, 1000) },
		"identity": func() error { w2 := w; w2.id = "g1b"; return m.check(n, w2, 1000) },
		"key":      func() error { w2 := w; w2.keyID = []byte(strings.Repeat("L", 32)); return m.check(n, w2, 1000) },
		"deadline": func() error { return m.check(n, w, 1001) },
		"payload":  func() error { w2 := w; w2.payload = []byte("p|Q"); return m.check(n, w2, 1000) },
	}
	for name, f := range refusals {
		if f() == nil {
			t.Errorf("accepted a message with another %s", name)
		}
	}
}

// TestStandaloneID checks pqsign's derivation against the IDs that
// tools/fixturegen wrote and r/pqid's tests check against the realm.
func TestStandaloneID(t *testing.T) {
	src, err := os.ReadFile("../../r/pqid/fixtures_test.gno")
	if err != nil {
		t.Skip("fixtures not found:", err)
	}
	re := regexp.MustCompile(`\{param: "([^"]+)", pk: "([^"]+)", id: "([^"]+)"\}`)
	found := re.FindAllStringSubmatch(string(src), -1)
	if len(found) < 3 {
		t.Fatalf("found %d keys", len(found))
	}
	for _, f := range found {
		pk, _ := base64.StdEncoding.DecodeString(f[2])
		if got := standaloneID(f[1], pk); got != f[3] {
			t.Errorf("standalone ID %s, fixture says %s", got, f[3])
		}
	}
	if !strings.HasPrefix(found[0][3], "pq1") || len(found[0][3]) != 3+64 {
		t.Errorf("unexpected ID form %s", found[0][3])
	}
}

// TestFixtureMessage parses a real message signed by tools/fixturegen and
// checks its key field against the fixture key.
func TestFixtureMessage(t *testing.T) {
	src, err := os.ReadFile("../../r/pqid/fixtures_test.gno")
	if err != nil {
		t.Skip("fixtures not found:", err)
	}
	keyRe := regexp.MustCompile(`"k1": \{param: "[^"]+", pk: "([^"]+)"`)
	msgRe := regexp.MustCompile(`"frank_x0_e2": \{\s*key: "k1",\s*msg: "([^"]+)"`)
	k, mm := keyRe.FindStringSubmatch(string(src)), msgRe.FindStringSubmatch(string(src))
	if k == nil || mm == nil {
		t.Fatal("fixture k1 or frank_x0_e2 not found")
	}
	pk, _ := base64.StdEncoding.DecodeString(k[1])
	raw, _ := base64.StdEncoding.DecodeString(mm[1])
	m, err := parseMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	if m.action != "authorize" || m.epoch != 2 || m.nonce != 0 || m.deadline != 1000 || string(m.payload) != "hello" ||
		!bytes.Equal(m.keyID, keyHash(pk)) {
		t.Fatalf("parsed %+v", m)
	}
}

// TestWindowMatchesRealm reads MaxDeadlineWindow from r/pqid.
func TestWindowMatchesRealm(t *testing.T) {
	src, err := os.ReadFile("../../r/pqid/message.gno")
	if err != nil {
		t.Skip("r/pqid not found:", err)
	}
	m := regexp.MustCompile(`(?m)^const MaxDeadlineWindow = (\d+)$`).FindStringSubmatch(string(src))
	if m == nil {
		t.Fatal("MaxDeadlineWindow not found in r/pqid/message.gno")
	}
	if v, _ := strconv.Atoi(m[1]); v != maxDeadlineWindow {
		t.Fatalf("pqid window %d, pqsign %d", v, maxDeadlineWindow)
	}
}

// TestDeadlineWindow: pqsign refuses a deadline that has passed or that is
// more than maxDeadlineWindow blocks after the node's height, whether it
// comes from -deadline or -ttl.
func TestDeadlineWindow(t *testing.T) {
	const h = 500
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"result":{"sync_info":{"latest_block_height":"%d"}}}`, h)
	}))
	defer srv.Close()
	n := netFlags{remote: srv.URL}
	for _, c := range []struct {
		deadline, ttl int64
		ok            bool
	}{
		{h + maxDeadlineWindow, 0, true},      // at the bound
		{h + maxDeadlineWindow + 1, 0, false}, // one past
		{h, 0, true},
		{h - 1, 0, false},
		{0, maxDeadlineWindow, true},
		{0, maxDeadlineWindow + 1, false},
		{0, 100, true},
	} {
		n.deadline, n.ttl = c.deadline, c.ttl
		d, err := n.resolveDeadline()
		if (err == nil) != c.ok {
			t.Errorf("deadline %d ttl %d: got %d, %v", c.deadline, c.ttl, d, err)
		}
	}
	if err := checkWindow(h+maxDeadlineWindow+1, h); err == nil || !strings.Contains(err.Error(), "more than 28800 blocks") {
		t.Errorf("checkWindow: %v", err)
	}
}

func TestShellJoin(t *testing.T) {
	got := shellJoin([]string{"gnokey", "-args", "a b", "-args", "it's", "-args", "AQID/w=="})
	if want := `gnokey -args 'a b' -args 'it'\''s' -args AQID/w==`; got != want {
		t.Fatalf("got %s", got)
	}
	if got := call("gno.land/r/x", "F", q("a\"b"), "7"); got != `gno.land/r/x.F("a\"b", 7)` {
		t.Fatalf("call: %s", got)
	}
	if !hasFlag([]string{"-payload", ""}, "payload") || !hasFlag([]string{"-payload="}, "payload") || hasFlag([]string{"-id", "x"}, "payload") {
		t.Fatal("hasFlag")
	}
}

// keyMsg builds a pqid message with a key payload (bind, register, rotate).
func keyMsg(action, id string, epoch, nonce uint64, keyID, pk []byte) message {
	return message{chainID: "dev", realm: "gno.land/r/ns/pqid", action: action, id: id, epoch: epoch, nonce: nonce,
		keyID: keyID, deadline: 1000, payload: keyPayload("SLH-DSA-SHA2-128s", pk)}
}

// TestDescribeShowsEverything: a rotation shows the key it rotates to, in
// full (parameter set, base64 key, SHA-256), so a phished rotation to an
// attacker's key is visible before signing.
func TestDescribeShowsEverything(t *testing.T) {
	pk := bytes.Repeat([]byte{7}, 32)
	cur := keyHash(bytes.Repeat([]byte{1}, 32))
	d := keyMsg("rotate", "pq1abc", 3, 4, cur, pk).describe()
	h := keyHash(pk)
	for _, want := range []string{"SLH-DSA-SHA2-128s", base64.StdEncoding.EncodeToString(pk), fmt.Sprintf("%x", h),
		fmt.Sprintf("%x", cur), "rotates the identity to", "epoch:    3", "nonce:    4", "identity: pq1abc"} {
		if !strings.Contains(d, want) {
			t.Errorf("describe lacks %q:\n%s", want, d)
		}
	}
	if d := (message{action: "revoke", id: "pq1abc", keyID: cur}).describe(); !strings.Contains(d, "REVOKES identity pq1abc") {
		t.Errorf("revoke: %s", d)
	}
	if d := (message{action: "authorize", keyID: cur, payload: []byte("post|hi")}).describe(); !strings.Contains(d, `"post|hi"`) {
		t.Errorf("authorize: %s", d)
	}
}

// TestSignNeedsExpectation: the generic sign command refuses a registry
// action unless the caller names the full SHA-256 of the key being bound,
// or the identity being revoked.
func TestSignNeedsExpectation(t *testing.T) {
	pk := bytes.Repeat([]byte{7}, 32)
	full := fmt.Sprintf("%x", keyHash(pk))
	other := fmt.Sprintf("%x", keyHash(bytes.Repeat([]byte{8}, 32)))
	for _, action := range []string{"bind", "register", "rotate", "rotate-new"} {
		m := keyMsg(action, "pq1abc", 0, 0, keyHash(pk), pk)
		if err := checkExpected(m, "", ""); err == nil || !strings.Contains(err.Error(), full) {
			t.Errorf("%s without -expect-new-key: %v", action, err)
		}
		if err := checkExpected(m, other, ""); err == nil {
			t.Errorf("%s with another key accepted", action)
		}
		if err := checkExpected(m, full[:16], ""); err == nil {
			t.Errorf("%s with a 16-hex key ID accepted", action)
		}
		if err := checkExpected(m, strings.ToUpper(full), ""); err != nil {
			t.Errorf("%s with the right key: %v", action, err)
		}
	}
	rv := message{action: "revoke", id: "pq1abc"}
	if checkExpected(rv, "", "") == nil || checkExpected(rv, "", "pq1abd") == nil || checkExpected(rv, full, "") == nil {
		t.Error("revoke accepted without naming the identity")
	}
	if err := checkExpected(rv, "", "pq1abc"); err != nil {
		t.Error(err)
	}
	if err := checkExpected(message{action: "authorize"}, "", ""); err != nil {
		t.Error(err)
	}
}

// fakeRegistry answers the qeval expressions crossCheck sends.
func fakeRegistry(answers map[string][]string) registryReader {
	return func(expr string) ([]string, error) {
		if v, ok := answers[expr]; ok {
			return v, nil
		}
		return nil, fmt.Errorf("unexpected query %s", expr)
	}
}

// TestCrossCheck: the nonce, epoch and key in the bytes to sign must be
// what the registry's read functions say; a node that returns a future
// nonce in a Digest helper is refused.
func TestCrossCheck(t *testing.T) {
	const pq = "gno.land/r/ns/pqid"
	pk := bytes.Repeat([]byte{7}, 32)
	pkB64 := base64.StdEncoding.EncodeToString(pk)
	reg := fakeRegistry(map[string][]string{
		pq + `.EpochOf("g1a")`:                      {"(2 uint64)"},
		pq + `.RealmNonceOf("g1a", "gno.land/r/x")`: {"(5 uint64)"},
		pq + `.NonceOf("g1a")`:                      {"(1 uint64)"},
		pq + `.KeyOf("g1a")`:                        {`("SLH-DSA-SHA2-128s" string)`, `("` + pkB64 + `" string)`},
		pq + `.Status("pq1new")`:                    {`("none" string)`},
		pq + `.Status("g1a")`:                       {`("active" string)`},
	})
	auth := message{action: "authorize", caller: "gno.land/r/x", id: "g1a", epoch: 2, nonce: 5, keyID: keyHash(pk)}
	if err := crossCheck(reg, pq, auth); err != nil {
		t.Fatal(err)
	}
	for name, m := range map[string]message{
		"future nonce":        func() message { x := auth; x.nonce = 6; return x }(),
		"old epoch":           func() message { x := auth; x.epoch = 1; return x }(),
		"other key":           func() message { x := auth; x.keyID = keyHash([]byte("x")); return x }(),
		"rotate nonce":        {action: "rotate", id: "g1a", epoch: 2, nonce: 2, keyID: keyHash(pk)},
		"register at nonce 1": keyMsg("register", "pq1new", 0, 1, keyHash(pk), pk),
		"bind an existing ID": keyMsg("bind", "g1a", 0, 0, keyHash(pk), pk),
	} {
		if err := crossCheck(reg, pq, m); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, m := range []message{
		{action: "revoke", id: "g1a", epoch: 2, nonce: 1, keyID: keyHash(pk)},
		keyMsg("register", "pq1new", 0, 0, keyHash(pk), pk),
	} {
		if err := crossCheck(reg, pq, m); err != nil {
			t.Errorf("%s: %v", m.action, err)
		}
	}
}

// TestQevalParsing: gnokey's qeval output, including the `( string)` that
// Gno v1.8.1 prints for a string that was never assigned.
func TestQevalParsing(t *testing.T) {
	vals, err := qevalLines("height: 0\ndata: (\"SLH-DSA-SHA2-128s\" string)\n(\"AQID\" string)\n")
	if err != nil || len(vals) != 2 {
		t.Fatalf("%v %v", vals, err)
	}
	for line, want := range map[string]string{`("a\"b" string)`: `a"b`, `( string)`: "", `("" string)`: ""} {
		if got, err := qevalValue(line, "string"); err != nil || got != want {
			t.Errorf("%s: %q %v", line, got, err)
		}
	}
	if got, err := qevalValue("(7 uint64)", "uint64"); err != nil || got != "7" {
		t.Errorf("uint64: %q %v", got, err)
	}
	if _, err := qevalValue("(7 int)", "uint64"); err == nil {
		t.Error("accepted another type")
	}
	if _, err := qevalLines("nothing"); err == nil {
		t.Error("accepted output without data")
	}
}

func TestPow(t *testing.T) {
	tok := []byte("challenge-token")
	n := solvePow(tok, 12)
	buf := append(append([]byte{}, tok...), make([]byte, 8)...)
	binary.BigEndian.PutUint64(buf[len(tok):], n)
	if leadingZeroBits(sha256.Sum256(buf)) < 12 {
		t.Fatal("solution does not meet the difficulty")
	}
	if leadingZeroBits([32]byte{0, 0x10}) != 11 || leadingZeroBits([32]byte{0x80}) != 0 {
		t.Fatal("leadingZeroBits")
	}
}

// TestGates: the action commands run every fetched message through preSign
// (field checks, then the registry cross-check) and ask before a registry
// action unless -yes; sign runs signChecks.
func TestGates(t *testing.T) {
	const pq = "gno.land/r/ns/pqid"
	pk := bytes.Repeat([]byte{7}, 32)
	pkB64 := base64.StdEncoding.EncodeToString(pk)
	reg := fakeRegistry(map[string][]string{
		pq + `.EpochOf("g1a")`:                      {"(0 uint64)"},
		pq + `.RealmNonceOf("g1a", "gno.land/r/x")`: {"(5 uint64)"},
		pq + `.KeyOf("g1a")`:                        {`("SLH-DSA-SHA2-128s" string)`, `("` + pkB64 + `" string)`},
	})
	n := netFlags{chainID: "dev", pqid: pq}
	w := want{action: "authorize", caller: "gno.land/r/x", id: "g1a", keyID: keyHash(pk), payload: []byte("p")}
	m := message{chainID: "dev", realm: pq, action: "authorize", caller: "gno.land/r/x", id: "g1a", nonce: 5,
		keyID: keyHash(pk), deadline: 1000, payload: []byte("p")}
	if err := preSign(m, n, w, 1000, reg); err != nil {
		t.Fatal(err)
	}
	future := m
	future.nonce = 6 // every field as asked, but a nonce the registry has not reached
	if err := preSign(future, n, w, 1000, reg); err == nil {
		t.Fatal("preSign accepted a future nonce")
	}
	if err := signChecks(future, n, pk, 900, reg, "", ""); err == nil {
		t.Fatal("signChecks accepted a future nonce")
	}
	if err := signChecks(m, n, pk, 900, reg, "", ""); err != nil {
		t.Fatal(err)
	}

	asked := 0
	ask := func(string) error { asked++; return errors.New("not confirmed") }
	for _, action := range []string{"bind", "register", "rotate", "revoke"} {
		if err := confirmAction(action, action, "g1a", false, ask); err == nil {
			t.Errorf("%s signed without confirmation", action)
		}
		if err := confirmAction(action, action, "g1a", true, ask); err != nil {
			t.Errorf("%s with -yes: %v", action, err)
		}
	}
	if err := confirmAction("withdraw", "authorize", "g1a", false, ask); err != nil || asked != 4 {
		t.Fatalf("asked %d times, err %v", asked, err)
	}
}

// TestSignAllowList: bare sign handles authorize only; registry actions
// need their expectation flags (TestSignNeedsExpectation); any other
// action is refused, whatever flags are given.
func TestSignAllowList(t *testing.T) {
	pk := bytes.Repeat([]byte{7}, 32)
	full := fmt.Sprintf("%x", keyHash(pk))
	if err := checkExpected(message{action: "authorize", id: "pq1abc"}, "", ""); err != nil {
		t.Fatalf("authorize: %v", err)
	}
	for _, action := range []string{"future-action", "Authorize", "authorize ", "", "admin", "bind2"} {
		m := keyMsg(action, "pq1abc", 0, 0, keyHash(pk), pk)
		for _, flags := range [][2]string{{"", ""}, {full, ""}, {"", "pq1abc"}, {full, "pq1abc"}} {
			if err := checkExpected(m, flags[0], flags[1]); err == nil || !strings.Contains(err.Error(), "unknown action") {
				t.Errorf("action %q with flags %v: %v", action, flags, err)
			}
		}
	}
	n := netFlags{chainID: "dev", pqid: "gno.land/r/ns/pqid"}
	m := message{chainID: "dev", realm: n.pqid, action: "future-action", id: "pq1abc", keyID: keyHash(pk), deadline: 100}
	if err := signChecks(m, n, pk, 90, fakeRegistry(nil), "", ""); err == nil || !strings.Contains(err.Error(), "unknown action") {
		t.Fatalf("signChecks on an unknown action: %v", err)
	}
}

// TestPowDifficultyCap: a service that asks for more than 40 bits (or 0)
// is refused at once instead of hashing forever.
func TestPowDifficultyCap(t *testing.T) {
	if maxPowBits != 40 {
		t.Fatal("maxPowBits must match guard.MaxDifficulty (40)")
	}
	for _, bits := range []byte{255, 41, 0} {
		tok := make([]byte, 91)
		tok[0], tok[1], tok[2] = 1, 1, bits
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"challenge": base64.StdEncoding.EncodeToString(tok), "difficulty": bits})
		}))
		done := make(chan error, 1)
		go func() { done <- cmdPow([]string{"-url", srv.URL, "-subject", "x"}) }()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "refusing") {
				t.Errorf("%d bits: %v", bits, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%d bits: still hashing after 5 s", bits)
		}
		srv.Close()
	}
	if checkDifficulty(40) != nil || checkDifficulty(21) != nil {
		t.Fatal("difficulties up to 40 must be accepted")
	}
}
