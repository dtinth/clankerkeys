package identity

import (
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	target, err := New("ezer", "https://keys.example.com/")
	if err != nil {
		t.Fatal(err)
	}
	s := target.Encode()
	if !strings.HasPrefix(s, "AGE-PLUGIN-CLANKERKEYS-1") {
		t.Fatalf("unexpected identity %s", s)
	}
	got, err := Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	if got != (Target{Keyring: "ezer", URL: "https://keys.example.com"}) {
		t.Errorf("got %+v", got)
	}
}

func TestValidation(t *testing.T) {
	for _, c := range [][2]string{{"Bad Name", "https://x"}, {"ok", "ftp://x"}, {"ok", "https://"}} {
		if _, err := New(c[0], c[1]); err == nil {
			t.Errorf("New(%q, %q) should fail", c[0], c[1])
		}
	}
}
