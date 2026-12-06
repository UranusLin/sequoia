package main

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

var testRealms = map[string]string{
	"pqid": "gno.land/r/ns/pqid", "pqboard": "gno.land/r/ns/pqboard", "pqnotary": "gno.land/r/ns/pqnotary",
	"pqvault": "gno.land/r/ns/pqvault", "pqcouncil": "gno.land/r/ns/pqcouncil",
}

const (
	testSID  = "pq1" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testAddr = "g1nlrqftc0k7pjmdgftw3tvgsmxhnupddexwz22j"
)

func b64n(n int) string { return base64.StdEncoding.EncodeToString(make([]byte, n)) }

func newTestValidator(t *testing.T, allow128f bool) *Validator {
	t.Helper()
	v, err := NewValidator(DefaultAllowlist(), testRealms, allow128f)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestAllowlistAccepts(t *testing.T) {
	v := newTestValidator(t, false)
	sig, pk := b64n(sigSize128), b64n(pkSize)
	ok := []struct {
		realm, fn string
		args      []string
	}{
		{"pqid", "Register", []string{param128s, pk, "123", sig}},
		{"gno.land/r/ns/pqid", "Rotate", []string{testSID, param128s, pk, "9", sig, sig}},
		{"pqid", "Revoke", []string{testAddr, "9", sig}},
		{"pqboard", "Post", []string{testSID, "hello, world ✓", "9", sig}},
		{"pqnotary", "Attest", []string{testSID, strings.Repeat("ab", 32), "", "9", sig}},
		{"pqvault", "Withdraw", []string{testSID, testAddr, "1000", "9", sig}},
		{"pqcouncil", "Approve", []string{"0", "3", testSID, "9", sig}},
		{"pqcouncil", "Propose", []string{"0", testSID, "Adopt | *this*", "9", sig}},
	}
	for _, c := range ok {
		got, err := v.Check(c.realm, c.fn, c.args)
		if err != nil {
			t.Errorf("%s.%s: %v", c.realm, c.fn, err)
			continue
		}
		if !strings.HasPrefix(got.Path, "gno.land/r/ns/") || got.GasWanted <= 0 {
			t.Errorf("%s.%s: bad path or gas: %+v", c.realm, c.fn, got)
		}
	}
}

func TestAllowlistRefuses(t *testing.T) {
	v := newTestValidator(t, false)
	sig, pk := b64n(sigSize128), b64n(pkSize)
	cases := []struct {
		name, realm, fn string
		args            []string
		status          int
	}{
		{"unknown realm", "gno.land/r/other/pqid", "Register", []string{param128s, pk, "1", sig}, 403},
		{"not allowlisted", "pqvault", "Deposit", []string{testSID}, 403},
		{"Bind needs the account key", "pqid", "Bind", []string{param128s, pk, "1", sig}, 403},
		{"Authorize from a user", "pqid", "Authorize", []string{testSID, "1", "x", sig}, 403},
		{"wrong arg count", "pqboard", "Post", []string{testSID, "hi", "1"}, 400},
		{"128f off by default", "pqid", "Register", []string{param128f, pk, "1", b64n(sigSize128f)}, 400},
		{"short sig", "pqboard", "Post", []string{testSID, "hi", "1", b64n(sigSize128 - 1)}, 400},
		{"sig with newline", "pqboard", "Post", []string{testSID, "hi", "1", sig[:100] + "\n" + sig[101:]}, 400},
		{"non-canonical b64 padding", "pqid", "Register", []string{param128s, b64n(pkSize)[:42] + "B=", "1", sig}, 400},
		{"bad id", "pqboard", "Post", []string{"pq1XYZ", "hi", "1", sig}, 400},
		{"truncated 40-hex id", "pqboard", "Post", []string{testSID[:43], "hi", "1", sig}, 400},
		{"65-hex id", "pqboard", "Post", []string{testSID + "0", "hi", "1", sig}, 400},
		{"empty text", "pqboard", "Post", []string{testSID, "", "1", sig}, 400},
		{"long text", "pqboard", "Post", []string{testSID, strings.Repeat("a", 281), "1", sig}, 400},
		{"control char", "pqboard", "Post", []string{testSID, "a\nb", "1", sig}, 400},
		{"bad utf8", "pqnotary", "Attest", []string{testSID, strings.Repeat("ab", 32), "\xff", "1", sig}, 400},
		{"long note", "pqnotary", "Attest", []string{testSID, strings.Repeat("ab", 32), strings.Repeat("n", 141), "1", sig}, 400},
		{"upper hash", "pqnotary", "Attest", []string{testSID, strings.Repeat("AB", 32), "", "1", sig}, 400},
		{"negative deadline", "pqboard", "Post", []string{testSID, "hi", "-1", sig}, 400},
		{"leading zero", "pqboard", "Post", []string{testSID, "hi", "01", sig}, 400},
		{"int overflow", "pqcouncil", "Approve", []string{"99999999999999999999", "0", testSID, "1", sig}, 400},
		{"propose: empty text", "pqcouncil", "Propose", []string{"0", testSID, "", "1", sig}, 400},
		{"propose: text over 280 bytes", "pqcouncil", "Propose", []string{"0", testSID, strings.Repeat("t", 281), "1", sig}, 400},
		{"propose: line break", "pqcouncil", "Propose", []string{"0", testSID, "a\nb", "1", sig}, 400},
		{"bad address", "pqvault", "Withdraw", []string{testSID, "g1short", "1", "1", sig}, 400},
		{"id as address", "pqvault", "Withdraw", []string{testSID, testSID, "1", "1", sig}, 400},
	}
	for _, c := range cases {
		_, err := v.Check(c.realm, c.fn, c.args)
		ve, ok := err.(*ValidationError)
		if !ok || ve.Status != c.status {
			t.Errorf("%s: got %v, want status %d", c.name, err, c.status)
		}
	}
}

func TestAllow128f(t *testing.T) {
	v := newTestValidator(t, true)
	if _, err := v.Check("pqid", "Register", []string{param128f, b64n(pkSize), "1", b64n(sigSize128f)}); err != nil {
		t.Fatal(err)
	}
}

func TestAllowlistNeedsRealmPath(t *testing.T) {
	if _, err := NewValidator(DefaultAllowlist(), map[string]string{"pqid": "x"}, false); err == nil {
		t.Fatal("an entry for a realm without a path must be refused")
	}
}

func TestLoadAllowlistFile(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) string {
		p := dir + "/a.json"
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	es, err := LoadAllowlist(write(`[{"realm":"myapp","func":"Do","gasWanted":70000000,
		"args":[{"name":"id","type":"id"},{"name":"msg","type":"text","min":1,"max":10},{"name":"sig","type":"sig"}]}]`))
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.Namespace = "ns"
	cfg.AddRealm("myapp", func(string) string { return "" })
	v, err := NewValidator(es, cfg.Realms, false)
	if err != nil {
		t.Fatal(err)
	}
	c, err := v.Check("myapp", "Do", []string{testSID, "hi", b64n(sigSize128)})
	if err != nil || c.Path != "gno.land/r/ns/myapp" || c.GasWanted != 70_000_000 {
		t.Fatalf("custom entry: %+v %v", c, err)
	}
	if _, err := v.Check("pqboard", "Post", []string{testSID, "hi", "1", b64n(sigSize128)}); err == nil {
		t.Fatal("a file replaces the built-in list")
	}
	for name, s := range map[string]string{
		"unknown type": `[{"realm":"myapp","func":"Do","gasWanted":1,"args":[{"name":"x","type":"coins"}]}]`,
		"bad realm":    `[{"realm":"../evil","func":"Do","gasWanted":1,"args":[]}]`,
		"no gas":       `[{"realm":"myapp","func":"Do","args":[]}]`,
		"not json":     `{`,
	} {
		if _, err := LoadAllowlist(write(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
