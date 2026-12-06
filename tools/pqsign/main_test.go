package main

import (
	"strings"
	"testing"
)

func TestParseMessage(t *testing.T) {
	// The TestEncodeMessage vector from r/pqid/pqid_test.gno.
	b := []byte("\x00\x00\x00\x03dev" +
		"\x00\x00\x00\x16gno.land/r/slhgno/pqid" +
		"\x00\x00\x00\x03act" +
		"\x00\x00\x00\x0cgno.land/r/x" +
		"\x00\x00\x00\x03g1a" +
		"\x01\x02\x03\x04\x05\x06\x07\x08" +
		"\x00\x00\x00\x03p|q")
	m, err := parseMessage(b)
	if err != nil {
		t.Fatal(err)
	}
	if m.chainID != "dev" || m.realm != "gno.land/r/slhgno/pqid" || m.action != "act" || m.caller != "gno.land/r/x" ||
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
