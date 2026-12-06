package main

import (
	"encoding/base64"
	"os"
	"regexp"
	"strings"
	"testing"
)

// sample has the same layout as TestEncodeMessage in r/pqid/pqid_test.gno.
var sample = []byte("\x00\x00\x00\x03dev" +
	"\x00\x00\x00\x12gno.land/r/ns/pqid" +
	"\x00\x00\x00\x03act" +
	"\x00\x00\x00\x0cgno.land/r/x" +
	"\x00\x00\x00\x03g1a" +
	"\x01\x02\x03\x04\x05\x06\x07\x08" +
	"\x00\x00\x00\x00\x00\x00\x03\xe8" +
	"\x00\x00\x00\x03p|q")

func TestParseMessage(t *testing.T) {
	m, err := parseMessage(sample)
	if err != nil {
		t.Fatal(err)
	}
	if m.chainID != "dev" || m.realm != "gno.land/r/ns/pqid" || m.action != "act" || m.caller != "gno.land/r/x" ||
		m.id != "g1a" || m.nonce != 0x0102030405060708 || m.deadline != 1000 || string(m.payload) != "p|q" {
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
	w := want{action: "act", caller: "gno.land/r/x", id: "g1a", payload: []byte("p|q")}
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
	if !strings.HasPrefix(found[0][3], "pq1") || len(found[0][3]) != 43 {
		t.Errorf("unexpected ID form %s", found[0][3])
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
