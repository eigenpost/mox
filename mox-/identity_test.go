package mox

import "testing"

func TestParseWebOrigin(t *testing.T) {
	good := map[string]string{
		"https://mail.example.org":      "https://mail.example.org",
		"HTTPS://Mail.Example.org:8443": "https://mail.example.org:8443",
		"https://[2001:db8::1]:443":     "https://[2001:db8::1]:443",
	}
	for in, exp := range good {
		if o, err := ParseWebOrigin(in); err != nil || o != exp {
			t.Fatalf("%s: got %q %v, want %q", in, o, err, exp)
		}
	}
	for _, s := range []string{"http://mail.example.org", "https://mail.example.org/", "https://mail.example.org/x", "https://user@mail.example.org", "https://mail.example.org?x", "https://mail.example.org#x", "https://:443", "https://mail.example.org:0", "https://mail.example.org:99999", "mail.example.org", ""} {
		if _, err := ParseWebOrigin(s); err == nil {
			t.Fatalf("%q accepted", s)
		}
	}
}
