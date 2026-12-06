package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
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
