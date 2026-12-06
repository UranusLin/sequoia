package main

import (
	"strings"
	"testing"
)

func TestParseMessage(t *testing.T) {
	// Same layout as TestEncodeMessage in r/pqid/pqid_test.gno.
	b := []byte("\x00\x00\x00\x03dev" +
		"\x00\x00\x00\x12gno.land/r/ns/pqid" +
		"\x00\x00\x00\x03act" +
		"\x00\x00\x00\x0cgno.land/r/x" +
		"\x00\x00\x00\x03g1a" +
		"\x01\x02\x03\x04\x05\x06\x07\x08" +
		"\x00\x00\x00\x03p|q")
	m, err := parseMessage(b)
	if err != nil {
		t.Fatal(err)
	}
	if m.chainID != "dev" || m.realm != "gno.land/r/ns/pqid" || m.action != "act" || m.caller != "gno.land/r/x" ||
		m.addr != "g1a" || m.nonce != 0x0102030405060708 || string(m.payload) != "p|q" {
		t.Fatalf("parsed %+v", m)
	}
	for _, bad := range [][]byte{b[:len(b)-1], append(append([]byte{}, b...), 0), b[:10], nil} {
		if _, err := parseMessage(bad); err == nil {
			t.Errorf("accepted malformed message of %d bytes", len(bad))
		}
	}
}

func TestShellJoin(t *testing.T) {
	got := shellJoin([]string{"gnokey", "-args", "a b", "-args", "it's", "-args", "AQID/w=="})
	if want := `gnokey -args 'a b' -args 'it'\''s' -args AQID/w==`; got != want {
		t.Fatalf("got %s", got)
	}
	if !strings.Contains(call("gno.land/r/x", "F", "a\"b"), `"a\"b"`) {
		t.Fatal("call does not quote")
	}
}

func TestCheckPayload(t *testing.T) {
	pk := []byte{1, 2, 3}
	good := append([]byte("\x00\x00\x00\x11SLH-DSA-SHA2-128s"), pk...)
	want := expected{param: "SLH-DSA-SHA2-128s", pk: pk}
	if err := checkPayload("rotate", good, want); err != nil {
		t.Fatal(err)
	}
	other := append([]byte("\x00\x00\x00\x11SLH-DSA-SHA2-128s"), 9, 9, 9)
	if checkPayload("rotate", other, want) == nil || checkPayload("bind", other, want) == nil {
		t.Error("accepted a payload for another key")
	}
	if checkPayload("bind", append([]byte("\x00\x00\x00\x11SLH-DSA-SHA2-128f"), pk...), want) == nil {
		t.Error("accepted a payload for another parameter set")
	}
	w := expected{to: "g1bob", amount: "100"}
	if err := checkPayload("withdraw", []byte("withdraw|g1bob|100ugnot"), w); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"withdraw|g1eve|100ugnot", "withdraw|g1bob|1000ugnot", "withdraw|g1bob|100uatom"} {
		if checkPayload("withdraw", []byte(bad), w) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if checkPayload("revoke", []byte("x"), expected{}) == nil {
		t.Error("accepted a non-empty revoke payload")
	}
}
