// Command age-plugin-clankerkeys is an age identity plugin that asks a clankerkeys
// server to unwrap file keys.
//
// age (or fnox's built-in age provider) runs it when an identity file holds an
// AGE-PLUGIN-CLANKERKEYS-1... line. It sends only the file's X25519 recipient stanzas
// to the server, signed with the session key that `clankerkeys request` (or
// `clankerkeys pickup`) saved, and hands the returned file key back to age. The encrypted payload never leaves this
// machine. Encrypting needs no plugin: encrypt to the keyring's age1... recipient.
package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"

	"filippo.io/age"
	"filippo.io/age/plugin"

	"github.com/dtinth/clankerkeys/internal/api"
	"github.com/dtinth/clankerkeys/internal/identity"
	"github.com/dtinth/clankerkeys/internal/session"
)

var version = "dev"

type keyringIdentity struct{ target identity.Target }

func (k keyringIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	var x25519 []api.Stanza
	for _, s := range stanzas {
		if s.Type == "X25519" {
			x25519 = append(x25519, api.Stanza{
				Type: s.Type, Args: s.Args, Body: base64.RawStdEncoding.EncodeToString(s.Body),
			})
		}
	}
	if len(x25519) == 0 {
		return nil, age.ErrIncorrectIdentity
	}
	t := k.target.WithURLOverride()
	sess, err := session.Load(t)
	if errors.Is(err, session.ErrNotFound) {
		return nil, fmt.Errorf("clankerkeys: no session for keyring %q at %s yet. "+
			"Ask for access with: clankerkeys request --url %s --keyring %s --reason '<why you need it>' "+
			"(or, through the MCP connector, call request_access and run clankerkeys pickup with its link)",
			t.Keyring, t.URL, t.URL, t.Keyring)
	} else if err != nil {
		return nil, fmt.Errorf("clankerkeys: %w", err)
	}
	client := api.New(t.URL)
	key, err := client.Unwrap(api.Signer{Key: sess.Key, Token: sess.Token}, t.Keyring, x25519)
	switch {
	case err == nil:
		return key.ExposeForAge(), nil
	case api.IsCode(err, "no_matching_stanza"):
		return nil, age.ErrIncorrectIdentity
	case api.IsCode(err, "session_pending"):
		return nil, fmt.Errorf("clankerkeys: the session for keyring %q is waiting for approval "+
			"(code %s). Wait for it with: clankerkeys wait --url %s --keyring %s",
			t.Keyring, sess.VerificationCode, t.URL, t.Keyring)
	case api.IsCode(err, "session_expired"), api.IsCode(err, "invalid_session_token"),
		api.IsCode(err, "session_denied"), api.IsCode(err, "session_revoked"):
		return nil, fmt.Errorf("clankerkeys: keyring %q: %w. Ask again with: "+
			"clankerkeys request --new --url %s --keyring %s --reason '<why you need it>'",
			t.Keyring, err, t.URL, t.Keyring)
	default:
		return nil, fmt.Errorf("clankerkeys: keyring %q: %w", t.Keyring, err)
	}
}

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--version" || os.Args[1] == "version") {
		fmt.Println("age-plugin-clankerkeys", version)
		return
	}
	api.Version = version
	p, err := plugin.New(identity.PluginName)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	p.HandleIdentity(func(data []byte) (age.Identity, error) {
		t, err := identity.Decode(data)
		if err != nil {
			return nil, err
		}
		return keyringIdentity{t}, nil
	})
	os.Exit(p.Main())
}
