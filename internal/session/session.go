// Package session stores approved (or pending) sessions on the local file system.
//
// One file per server URL and keyring, readable only by the current user:
//
//	$CLANKERKEYS_SESSION_DIR, or $XDG_STATE_HOME/clankerkeys/sessions,
//	or ~/.local/state/clankerkeys/sessions
package session

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/dtinth/clankerkeys/internal/identity"
	"github.com/dtinth/clankerkeys/internal/protocol"
	"github.com/dtinth/clankerkeys/internal/secret"
)

// Session is a saved session for one keyring.
type Session struct {
	Target           identity.Target
	SessionID        string
	Token            secret.Text
	Key              protocol.SigningKey
	VerificationCode string
	CreatedAt        time.Time
}

type fileFormat struct {
	Version          int       `json:"version"`
	URL              string    `json:"url"`
	Keyring          string    `json:"keyring"`
	SessionID        string    `json:"session_id"`
	Token            string    `json:"token"`
	PrivateKeySeed   string    `json:"private_key_seed"`
	VerificationCode string    `json:"verification_code"`
	CreatedAt        time.Time `json:"created_at"`
}

// ErrNotFound means no session is saved for the target.
var ErrNotFound = errors.New("no saved session")

// Dir is where session files live.
func Dir() (string, error) {
	if d := os.Getenv("CLANKERKEYS_SESSION_DIR"); d != "" {
		return d, nil
	}
	if d := os.Getenv("XDG_STATE_HOME"); d != "" {
		return filepath.Join(d, "clankerkeys", "sessions"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "state", "clankerkeys", "sessions"), nil
}

// Path is the session file for a target.
func Path(t identity.Target) (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	host := "server"
	if u, err := url.Parse(t.URL); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	sum := sha256.Sum256([]byte(t.URL + "\n" + t.Keyring))
	return filepath.Join(dir, fmt.Sprintf("%s@%s-%s.json", t.Keyring, host, hex.EncodeToString(sum[:4]))), nil
}

// Save writes the session file with mode 0600.
func Save(s Session) (string, error) {
	path, err := Path(s.Target)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(fileFormat{
		Version:          1,
		URL:              s.Target.URL,
		Keyring:          s.Target.Keyring,
		SessionID:        s.SessionID,
		Token:            s.Token.ExposeForStorage(),
		PrivateKeySeed:   base64.StdEncoding.EncodeToString(s.Key.ExposeSeedForStorage()),
		VerificationCode: s.VerificationCode,
		CreatedAt:        s.CreatedAt,
	}, "", "  ")
	if err != nil {
		return "", err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return "", err
	}
	return path, os.Rename(tmp, path)
}

// Load reads the session for a target, or returns ErrNotFound.
func Load(t identity.Target) (Session, error) {
	path, err := Path(t)
	if err != nil {
		return Session{}, err
	}
	return LoadFile(path)
}

// LoadFile reads one session file.
func LoadFile(path string) (Session, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Session{}, ErrNotFound
	} else if err != nil {
		return Session{}, err
	}
	var f fileFormat
	if err := json.Unmarshal(data, &f); err != nil {
		return Session{}, fmt.Errorf("%s: %w", path, err)
	}
	seed, err := base64.StdEncoding.DecodeString(f.PrivateKeySeed)
	if err != nil {
		return Session{}, fmt.Errorf("%s: bad private key", path)
	}
	key, err := protocol.SigningKeyFromSeed(seed)
	if err != nil {
		return Session{}, fmt.Errorf("%s: %w", path, err)
	}
	return Session{
		Target:           identity.Target{Keyring: f.Keyring, URL: f.URL},
		SessionID:        f.SessionID,
		Token:            secret.NewText(f.Token),
		Key:              key,
		VerificationCode: f.VerificationCode,
		CreatedAt:        f.CreatedAt,
	}, nil
}

// Delete removes the session file for a target, if any.
func Delete(t identity.Target) error {
	path, err := Path(t)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// List returns the paths of all saved session files.
func List() ([]string, error) {
	dir, err := Dir()
	if err != nil {
		return nil, err
	}
	return filepath.Glob(filepath.Join(dir, "*.json"))
}
