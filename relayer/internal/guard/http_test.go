package guard

import (
	"net/http/httptest"
	"testing"
)

func TestClientKey(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.9":                   "203.0.113.9",
		"::ffff:203.0.113.9":            "203.0.113.9",
		"2001:db8:1:2:3:4:5:6":          "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff:ffff:ffff:1": "2001:db8:1:2::/64",
		"2001:db8:1:3::1":               "2001:db8:1:3::/64",
		"fe80::1%en0":                   "fe80::/64",
		"not-an-ip":                     "not-an-ip",
	} {
		if got := ClientKey(in); got != want {
			t.Errorf("ClientKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClientIP(t *testing.T) {
	proxies, err := ParseTrustedProxies("127.0.0.1, 172.31.90.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseTrustedProxies("10.0.0.0/33"); err == nil {
		t.Fatal("a bad CIDR must be refused")
	}
	req := func(peer string, xff ...string) string {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = peer
		for _, v := range xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		return ClientIP(r, proxies)
	}
	cases := []struct {
		got, want, why string
	}{
		{req("198.51.100.7:1", "1.2.3.4"), "198.51.100.7", "a peer that is not a proxy cannot set its address"},
		{ClientIP(httptest.NewRequest("GET", "/", nil), nil), "192.0.2.1", "no proxies configured: the peer"},
		{req("127.0.0.1:1"), "127.0.0.1", "a proxy without the header"},
		{req("127.0.0.1:1", "1.2.3.4"), "1.2.3.4", "one trusted hop"},
		{req("127.0.0.1:1", "6.6.6.6, 1.2.3.4"), "1.2.3.4", "the client's own entry on the left is ignored"},
		{req("127.0.0.1:1", "6.6.6.6", "1.2.3.4, 172.31.90.1"), "1.2.3.4", "several header lines, trusted hops skipped"},
		{req("127.0.0.1:1", "1.2.3.4, garbage"), "127.0.0.1", "a malformed last entry: stop at the proxy"},
		{req("[::1]:1", "1.2.3.4"), "::1", "::1 is not in the list"},
		{req("172.31.90.1:1", "2001:db8::1"), "2001:db8::1", "IPv6 client behind the bridge gateway"},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s: got %q, want %q", c.why, c.got, c.want)
		}
	}
}
