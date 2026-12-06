package gnochain

import (
	"strings"
	"testing"

	"github.com/gnolang/gno/tm2/pkg/crypto/bip39"
	"github.com/gnolang/gno/tm2/pkg/crypto/keys"
)

func testMnemonic(t *testing.T) string {
	t.Helper()
	ent, err := bip39.NewEntropy(256)
	if err != nil {
		t.Fatal(err)
	}
	m, err := bip39.NewMnemonic(ent)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TestKeySources loads the same key from a mnemonic and from a gnokey
// keybase directory, and checks both give the same address.
func TestKeySources(t *testing.T) {
	m := testMnemonic(t)
	fromMnemonic, err := NewSigner("dev", KeySource{Mnemonic: m})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	kb, err := keys.NewKeyBaseFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kb.CreateAccount("relayer", m, "", "pw-123", 0, 0); err != nil {
		t.Fatal(err)
	}
	kb.CloseDB()
	fromKeybase, err := NewSigner("dev", KeySource{KeybaseDir: dir, KeyName: "relayer", KeyPassword: "pw-123"})
	if err != nil {
		t.Fatal(err)
	}
	a, _ := fromMnemonic.Info()
	b, _ := fromKeybase.Info()
	if a.GetAddress() != b.GetAddress() {
		t.Fatalf("addresses differ: %s %s", a.GetAddress(), b.GetAddress())
	}

	if _, err := NewSigner("dev", KeySource{KeybaseDir: dir, KeyName: "relayer", KeyPassword: "badpass-xyz"}); err == nil ||
		strings.Contains(err.Error(), "badpass") {
		t.Fatalf("wrong password: %v", err)
	}
	bad := "abandon secretword " + m
	if _, err := NewSigner("dev", KeySource{Mnemonic: bad}); err == nil || strings.Contains(err.Error(), "secretword") {
		t.Fatalf("invalid mnemonic must fail without echoing it: %v", err)
	}
	if _, err := NewSigner("dev", KeySource{Mnemonic: m, KeybaseDir: dir}); err == nil {
		t.Fatal("both sources set must be refused")
	}
	if _, err := NewSigner("dev", KeySource{}); err == nil {
		t.Fatal("no key must be refused")
	}
}

func TestChainError(t *testing.T) {
	// The shape seen from gnodev v1.8.1 for a formatted realm panic.
	log := "msg:0,success:false,log:--= Error =--\n" +
		`Data: errors.FmtError{format:"pqid: invalid signature for gno.land/r/x/pqnotary", args:[]interface {}(nil)}` +
		"\nMsg Traces:\n    0  /x.go:1 - deliver transaction failed\nStack Trace:\n    0  runtime/debug..."
	if got := ChainError(nil, log); got != "pqid: invalid signature for gno.land/r/x/pqnotary" {
		t.Fatalf("got %q", got)
	}
	if got := ChainError(nil, "--= Error =--\nData: \"pqboard: cooldown\"\nMsg Traces:"); got != "pqboard: cooldown" {
		t.Fatalf("quoted: got %q", got)
	}
	if got := ChainError(nil, "insufficient fees\nmore"); got != "insufficient fees" {
		t.Fatalf("plain: got %q", got)
	}
}

func TestQEvalString(t *testing.T) {
	for raw, want := range map[string]string{`("active" string)`: "active", "( string)": "", `("" string)`: "", `("a\"b" string)` + "\n": `a"b`} {
		if got, err := QEvalString(raw); err != nil || got != want {
			t.Errorf("%q: %q %v", raw, got, err)
		}
	}
	if _, err := QEvalString("(1 int)"); err == nil {
		t.Error("accepted an int")
	}
}

func TestLoadKeySource(t *testing.T) {
	env := map[string]string{"FUNDER_MNEMONIC": " words ", "FUNDER_KEY_PASSWORD": "pw", "FUNDER_KEY_NAME": "k"}
	ks := LoadKeySource("FUNDER", func(k string) string { return env[k] }, func(k string) error { delete(env, k); return nil })
	if ks.Mnemonic != "words" || ks.KeyPassword != "pw" || ks.KeyName != "k" {
		t.Fatalf("%+v", ks)
	}
	if _, ok := env["FUNDER_MNEMONIC"]; ok {
		t.Fatal("mnemonic left in the environment")
	}
	if _, ok := env["FUNDER_KEY_PASSWORD"]; ok {
		t.Fatal("password left in the environment")
	}
}
