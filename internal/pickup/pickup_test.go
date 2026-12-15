package pickup

import (
	"fmt"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	cases := []struct{ in, server string }{
		{"https://keys.example.com/pickup#ckp_abc", "https://keys.example.com"},
		{"  https://keys.example.com/pickup/#ckp_abc\n", "https://keys.example.com"},
		{"https://example.com/keys/pickup#ckp_abc", "https://example.com/keys"},
		{"https://keys.example.com:8443/pickup#ckp_abc", "https://keys.example.com:8443"},
		{"http://127.0.0.1:8000/pickup#ckp_abc", "http://127.0.0.1:8000"},
		{"http://localhost:8000/pickup#ckp_abc", "http://localhost:8000"},
		{"http://[::1]:8000/pickup#ckp_abc", "http://[::1]:8000"},
	}
	for _, c := range cases {
		l, err := Parse(c.in)
		if err != nil {
			t.Fatalf("%q: %v", c.in, err)
		}
		if l.ServerURL != c.server {
			t.Errorf("%q: server %q, want %q", c.in, l.ServerURL, c.server)
		}
		if l.Code.IsZero() {
			t.Errorf("%q: no code", c.in)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	for _, in := range []string{
		"",
		"ckp_abc",
		"https://keys.example.com/pickup",
		"https://keys.example.com/pickup#",
		"https://keys.example.com/pickup#ckp_",
		"https://keys.example.com/pickup#cks_abc",
		"https://keys.example.com/approve/1#ckp_abc",
		"http://keys.example.com/pickup#ckp_abc",
		"ftp://keys.example.com/pickup#ckp_abc",
		"https://user@keys.example.com/pickup#ckp_abc",
		"https://keys.example.com/pickup?x=1#ckp_abc",
	} {
		if _, err := Parse(in); err == nil {
			t.Errorf("%q: parsed, want an error", in)
		}
	}
}

func TestCodeStaysRedacted(t *testing.T) {
	l, err := Parse("https://keys.example.com/pickup#ckp_topsecret")
	if err != nil {
		t.Fatal(err)
	}
	if s := fmt.Sprintf("%v %+v %#v", l, l, l); strings.Contains(s, "topsecret") {
		t.Fatalf("pickup code printed: %s", s)
	}
}
