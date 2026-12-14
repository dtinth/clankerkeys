// Package protocol implements request signing and verification codes, matching
// server/keyrings/signing.py. Both are tested against testdata/signing-vector.json.
package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	signatureDomain    = "clankerkeys-request-v1"
	verificationDomain = "clankerkeys verification code v1\n"

	HeaderSession   = "Clankerkeys-Session"
	HeaderTimestamp = "Clankerkeys-Timestamp"
	HeaderSignature = "Clankerkeys-Signature"
)

// CanonicalString is what a session signs for each request.
func CanonicalString(method, path, timestamp string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(strings.Join([]string{
		signatureDomain, strings.ToUpper(method), path, timestamp, hex.EncodeToString(sum[:]),
	}, "\n"))
}

// VerificationCode is the short code shown by the CLI and on the approval page.
func VerificationCode(publicKey ed25519.PublicKey) string {
	sum := sha256.Sum256(append([]byte(verificationDomain), publicKey...))
	code := base32.StdEncoding.EncodeToString(sum[:])[:8]
	return code[:4] + "-" + code[4:]
}

// SigningKey is a session's Ed25519 key. It prints as "[redacted]".
type SigningKey struct{ k ed25519.PrivateKey }

// GenerateSigningKey makes a fresh session key.
func GenerateSigningKey() (SigningKey, error) {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	return SigningKey{k}, err
}

// SigningKeyFromSeed rebuilds a key saved with ExposeSeedForStorage.
func SigningKeyFromSeed(seed []byte) (SigningKey, error) {
	if len(seed) != ed25519.SeedSize {
		return SigningKey{}, fmt.Errorf("session key seed must be %d bytes", ed25519.SeedSize)
	}
	return SigningKey{ed25519.NewKeyFromSeed(seed)}, nil
}

// Public returns the public half.
func (s SigningKey) Public() ed25519.PublicKey { return s.k.Public().(ed25519.PublicKey) }

// PublicBase64 is the public key as the server expects it.
func (s SigningKey) PublicBase64() string { return base64.StdEncoding.EncodeToString(s.Public()) }

// SignRequest returns the base64 signature for a request.
func (s SigningKey) SignRequest(method, path, timestamp string, body []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(s.k, CanonicalString(method, path, timestamp, body)))
}

// ExposeSeedForStorage returns the private seed, to write to the session file.
func (s SigningKey) ExposeSeedForStorage() []byte { return s.k.Seed() }

func (SigningKey) String() string             { return "[redacted]" }
func (SigningKey) GoString() string           { return "[redacted]" }
func (SigningKey) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("[redacted]")) }
