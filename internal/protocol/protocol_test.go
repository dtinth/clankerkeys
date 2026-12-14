package protocol

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

type vector struct {
	SeedBase64       string `json:"seed_base64"`
	PublicKeyBase64  string `json:"public_key_base64"`
	Method           string `json:"method"`
	Path             string `json:"path"`
	Timestamp        string `json:"timestamp"`
	Body             string `json:"body"`
	Canonical        string `json:"canonical"`
	Signature        string `json:"signature"`
	VerificationCode string `json:"verification_code"`
}

func TestSigningVector(t *testing.T) {
	data, err := os.ReadFile("../../testdata/signing-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	seed, _ := base64.StdEncoding.DecodeString(v.SeedBase64)
	key, err := SigningKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	if got := key.PublicBase64(); got != v.PublicKeyBase64 {
		t.Errorf("public key %s, want %s", got, v.PublicKeyBase64)
	}
	if got := string(CanonicalString(v.Method, v.Path, v.Timestamp, []byte(v.Body))); got != v.Canonical {
		t.Errorf("canonical %q, want %q", got, v.Canonical)
	}
	if got := key.SignRequest(v.Method, v.Path, v.Timestamp, []byte(v.Body)); got != v.Signature {
		t.Errorf("signature %s, want %s", got, v.Signature)
	}
	if got := VerificationCode(key.Public()); got != v.VerificationCode {
		t.Errorf("verification code %s, want %s", got, v.VerificationCode)
	}
}

func TestSigningKeyIsRedacted(t *testing.T) {
	key, _ := GenerateSigningKey()
	seed := base64.StdEncoding.EncodeToString(key.ExposeSeedForStorage())
	out := fmt.Sprintf("%v %+v %#v %x %s", key, key, key, key, key)
	if strings.Contains(out, seed) || !strings.Contains(out, "[redacted]") {
		t.Errorf("signing key printed: %s", out)
	}
}
