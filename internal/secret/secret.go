// Package secret holds types for secret values that refuse to be printed or serialized.
//
// The worst mistake a clankerkeys client can make is to leak a file key, a session
// token or a session private key into a log line, an error message or a JSON file it
// did not mean to write. These types make that hard: fmt prints them as "[redacted]",
// and JSON/text marshaling fails. The raw value comes out only through methods named
// Expose*, and TestExposeCallSites checks where in the code those are called.
package secret

import (
	"errors"
	"fmt"
)

const redacted = "[redacted]"

var errMarshal = errors.New("secret values must not be marshaled")

// FileKey is the 16-byte age file key returned by the keyring server.
type FileKey struct{ b []byte }

// NewFileKey copies b into a FileKey. It must be 16 bytes long.
func NewFileKey(b []byte) (FileKey, error) {
	if len(b) != 16 {
		return FileKey{}, fmt.Errorf("file key must be 16 bytes, got %d", len(b))
	}
	return FileKey{append([]byte(nil), b...)}, nil
}

// ExposeForAge returns the raw file key, to hand back to age and nothing else.
func (k FileKey) ExposeForAge() []byte { return append([]byte(nil), k.b...) }

func (FileKey) String() string                 { return redacted }
func (FileKey) GoString() string               { return redacted }
func (FileKey) Format(f fmt.State, _ rune)     { _, _ = f.Write([]byte(redacted)) }
func (FileKey) MarshalJSON() ([]byte, error)   { return nil, errMarshal }
func (FileKey) MarshalText() ([]byte, error)   { return nil, errMarshal }
func (FileKey) MarshalBinary() ([]byte, error) { return nil, errMarshal }

// Text is a secret string: a session token, a client credential or a pickup code.
type Text struct{ s string }

// NewText wraps s.
func NewText(s string) Text { return Text{s} }

// IsZero reports whether the value is empty.
func (t Text) IsZero() bool { return t.s == "" }

// ExposeForHeader returns the raw value, to put in an HTTP header.
func (t Text) ExposeForHeader() string { return t.s }

// ExposeForRequestBody returns the raw value, to send in a JSON request body.
func (t Text) ExposeForRequestBody() string { return t.s }

// ExposeForStorage returns the raw value, to write to the session file.
func (t Text) ExposeForStorage() string { return t.s }

func (Text) String() string                 { return redacted }
func (Text) GoString() string               { return redacted }
func (Text) Format(f fmt.State, _ rune)     { _, _ = f.Write([]byte(redacted)) }
func (Text) MarshalJSON() ([]byte, error)   { return nil, errMarshal }
func (Text) MarshalText() ([]byte, error)   { return nil, errMarshal }
func (Text) MarshalBinary() ([]byte, error) { return nil, errMarshal }
