// Package api is the HTTP client for the clankerkeys server.
package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/dtinth/clankerkeys/internal/protocol"
	"github.com/dtinth/clankerkeys/internal/secret"
)

// Version is set by the commands from their build version.
var Version = "dev"

// Error is an error response from the server.
type Error struct {
	Status  int
	Code    string `json:"error"`
	Message string `json:"message"`
}

func (e *Error) Error() string {
	return fmt.Sprintf("%s (HTTP %d): %s", e.Code, e.Status, e.Message)
}

// IsCode reports whether err is a server error with the given code.
func IsCode(err error, code string) bool {
	var e *Error
	return errors.As(err, &e) && e.Code == code
}

// Client talks to one server.
type Client struct {
	BaseURL string
	// Credential is sent as "Authorization: Bearer ...". When empty, no Authorization
	// header is sent, so a network proxy can add it (as Claude Code cloud
	// environments do with network secrets).
	Credential secret.Text
	HTTP       *http.Client
	Now        func() time.Time
}

// New makes a client, reading the credential from CLANKERKEYS_CLIENT_CREDENTIAL.
func New(baseURL string) *Client {
	return &Client{
		BaseURL:    baseURL,
		Credential: secret.NewText(os.Getenv("CLANKERKEYS_CLIENT_CREDENTIAL")),
		HTTP:       &http.Client{Timeout: 30 * time.Second},
		Now:        time.Now,
	}
}

// SessionInfo is the server's view of a session.
type SessionInfo struct {
	SessionID        string `json:"session_id"`
	Keyring          string `json:"keyring"`
	Recipient        string `json:"recipient"`
	Status           string `json:"status"`
	VerificationCode string `json:"verification_code"`
	ApproveURL       string `json:"approve_url"`
	CreatedAt        string `json:"created_at"`
	LastUsedAt       string `json:"last_used_at"`
	IdleDays         int    `json:"idle_days"`
}

// Signer identifies the session making a request.
type Signer struct {
	Key   protocol.SigningKey
	Token secret.Text // empty when creating a session
}

func (c *Client) do(method, path string, body any, signer *Signer, out any) error {
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return err
		}
	}
	u, err := url.Parse(c.BaseURL + path)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(method, u.String(), bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "clankerkeys/"+Version)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if !c.Credential.IsZero() {
		req.Header.Set("Authorization", "Bearer "+c.Credential.ExposeForHeader())
	}
	if signer != nil {
		ts := strconv.FormatInt(c.Now().Unix(), 10)
		req.Header.Set(protocol.HeaderTimestamp, ts)
		req.Header.Set(protocol.HeaderSignature, signer.Key.SignRequest(method, u.EscapedPath(), ts, raw))
		if !signer.Token.IsZero() {
			req.Header.Set(protocol.HeaderSession, signer.Token.ExposeForHeader())
		}
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		e := &Error{Status: res.StatusCode}
		if json.Unmarshal(data, e) != nil || e.Code == "" {
			e.Code, e.Message = "http_error", http.StatusText(res.StatusCode)
		}
		return e
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// CreateSession asks for access to a keyring. The session starts pending.
func (c *Client) CreateSession(key protocol.SigningKey, keyring, reason, label string) (SessionInfo, secret.Text, error) {
	var out struct {
		SessionInfo
		Token string `json:"token"`
	}
	err := c.do("POST", "/v1/sessions", map[string]string{
		"keyring": keyring, "public_key": key.PublicBase64(), "reason": reason, "label": label,
	}, &Signer{Key: key}, &out)
	return out.SessionInfo, secret.NewText(out.Token), err
}

// Pickup claims a request that a connector made, binding it to key. The pickup code
// is the only credential: no client credential is needed, and it works once.
func (c *Client) Pickup(key protocol.SigningKey, code secret.Text, label string) (SessionInfo, secret.Text, error) {
	var out struct {
		SessionInfo
		Token string `json:"token"`
	}
	err := c.do("POST", "/v1/pickup", map[string]string{
		"pickup_code": code.ExposeForRequestBody(), "public_key": key.PublicBase64(), "label": label,
	}, &Signer{Key: key}, &out)
	return out.SessionInfo, secret.NewText(out.Token), err
}

// Current returns the server's view of the signer's session.
func (c *Client) Current(s Signer) (SessionInfo, error) {
	var out SessionInfo
	err := c.do("GET", "/v1/sessions/current", nil, &s, &out)
	return out, err
}

// Stanza is an age recipient stanza.
type Stanza struct {
	Type string   `json:"type"`
	Args []string `json:"args"`
	Body string   `json:"body"` // unpadded base64
}

// Unwrap asks the server for the file key.
func (c *Client) Unwrap(s Signer, keyring string, stanzas []Stanza) (secret.FileKey, error) {
	var out struct {
		FileKey string `json:"file_key"`
	}
	if err := c.do("POST", "/v1/keyrings/"+url.PathEscape(keyring)+"/unwrap",
		map[string]any{"stanzas": stanzas}, &s, &out); err != nil {
		return secret.FileKey{}, err
	}
	raw, err := base64.StdEncoding.DecodeString(out.FileKey)
	if err != nil {
		return secret.FileKey{}, errors.New("server returned a malformed file key")
	}
	return secret.NewFileKey(raw)
}

// Recipient returns a keyring's age recipient.
func (c *Client) Recipient(keyring string) (string, error) {
	var out struct {
		Recipient string `json:"recipient"`
	}
	err := c.do("GET", "/v1/keyrings/"+url.PathEscape(keyring), nil, nil, &out)
	return out.Recipient, err
}
