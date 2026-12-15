package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/dtinth/clankerkeys/internal/identity"
	"github.com/dtinth/clankerkeys/internal/protocol"
	"github.com/dtinth/clankerkeys/internal/session"
)

// fakePickupServer answers /v1/pickup like the real server, checking the signature.
func fakePickupServer(t *testing.T, wrongCode bool) (*httptest.Server, *http.Header) {
	t.Helper()
	var seen http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/pickup" || r.Method != "POST" {
			http.NotFound(w, r)
			return
		}
		seen = r.Header.Clone()
		var body struct{ PickupCode, PublicKey string }
		raw := new(bytes.Buffer)
		_, _ = raw.ReadFrom(r.Body)
		_ = json.Unmarshal(raw.Bytes(), &struct {
			PickupCode *string `json:"pickup_code"`
			PublicKey  *string `json:"public_key"`
		}{&body.PickupCode, &body.PublicKey})
		if body.PickupCode != "ckp_good" {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"invalid_pickup_code","message":"unknown pickup code"}`))
			return
		}
		pub, _ := base64.StdEncoding.DecodeString(body.PublicKey)
		sig, _ := base64.StdEncoding.DecodeString(r.Header.Get(protocol.HeaderSignature))
		msg := protocol.CanonicalString("POST", "/v1/pickup", r.Header.Get(protocol.HeaderTimestamp), raw.Bytes())
		if !ed25519.Verify(pub, msg, sig) {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"bad_signature","message":"bad signature"}`))
			return
		}
		code := protocol.VerificationCode(pub)
		if wrongCode {
			code = "AAAA-AAAA"
		}
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"session_id": "s1", "keyring": "alpha", "status": "pending",
			"verification_code": code, "approve_url": "http://x/approve/s1/", "token": "cks_t",
		})
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

func TestPickupSavesTheSessionWithoutAClientCredential(t *testing.T) {
	t.Setenv("CLANKERKEYS_SESSION_DIR", t.TempDir())
	t.Setenv("CLANKERKEYS_CLIENT_CREDENTIAL", "")
	srv, seen := fakePickupServer(t, false)
	var out, errOut bytes.Buffer
	if err := run([]string{"pickup", srv.URL + "/pickup#ckp_good", "--no-wait"}, &out, &errOut); err != nil {
		t.Fatal(err, errOut.String())
	}
	if (*seen).Get("Authorization") != "" {
		t.Error("pickup sent an Authorization header")
	}
	if !strings.Contains(out.String(), "Verification code:") {
		t.Errorf("output: %s", out.String())
	}
	target, _ := identity.New("alpha", srv.URL)
	sess, err := session.Load(target)
	if err != nil {
		t.Fatal(err)
	}
	if sess.SessionID != "s1" || sess.Token.IsZero() {
		t.Errorf("saved session: %v", sess.SessionID)
	}
	if strings.Contains(out.String()+errOut.String(), "ckp_good") || strings.Contains(out.String(), "cks_t") {
		t.Error("printed a secret")
	}
}

func TestPickupFlagsBeforeTheLink(t *testing.T) {
	t.Setenv("CLANKERKEYS_SESSION_DIR", t.TempDir())
	srv, _ := fakePickupServer(t, false)
	var out, errOut bytes.Buffer
	if err := run([]string{"pickup", "--no-wait", srv.URL + "/pickup#ckp_good"}, &out, &errOut); err != nil {
		t.Fatal(err, errOut.String())
	}
}

func TestPickupRefusesAMismatchedVerificationCode(t *testing.T) {
	t.Setenv("CLANKERKEYS_SESSION_DIR", t.TempDir())
	srv, _ := fakePickupServer(t, true)
	var out, errOut bytes.Buffer
	err := run([]string{"pickup", srv.URL + "/pickup#ckp_good", "--no-wait"}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "verification code") {
		t.Fatalf("err = %v", err)
	}
	if paths, _ := session.List(); len(paths) != 0 {
		t.Error("saved a session it should not trust")
	}
}

func TestPickupUnknownCodeExitsWith2(t *testing.T) {
	t.Setenv("CLANKERKEYS_SESSION_DIR", t.TempDir())
	srv, _ := fakePickupServer(t, false)
	var out, errOut bytes.Buffer
	err := run([]string{"pickup", srv.URL + "/pickup#ckp_bad", "--no-wait"}, &out, &errOut)
	ee, ok := err.(exitError)
	if !ok || ee.code != 2 {
		t.Fatalf("err = %#v", err)
	}
}

func TestPickupChecksTheIdentityServer(t *testing.T) {
	t.Setenv("CLANKERKEYS_SESSION_DIR", t.TempDir())
	t.Setenv("CLANKERKEYS_URL", "")
	dir := t.TempDir()
	other, _ := identity.New("alpha", "https://elsewhere.example")
	path := dir + "/k.identity"
	if err := writeFile(path, other.Encode()+"\n"); err != nil {
		t.Fatal(err)
	}
	srv, seen := fakePickupServer(t, false)
	var out, errOut bytes.Buffer
	err := run([]string{"pickup", srv.URL + "/pickup#ckp_good", "--identity", path, "--no-wait"}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "points at https://elsewhere.example") {
		t.Fatalf("err = %v", err)
	}
	if *seen != nil {
		t.Error("used the pickup link anyway")
	}
}

func TestPickupNeedsALink(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := run([]string{"pickup"}, &out, &errOut); err == nil {
		t.Fatal("no error")
	}
}

func writeFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o600)
}
