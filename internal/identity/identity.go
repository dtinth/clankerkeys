// Package identity encodes and parses clankerkeys age plugin identities.
//
// An identity is AGE-PLUGIN-CLANKERKEYS-1<bech32 of "<keyring> <server url>">.
// It holds no secret, so it can be committed next to fnox.toml.
package identity

import (
	"bufio"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"

	"filippo.io/age/plugin"
)

// PluginName is the age plugin name: age runs "age-plugin-clankerkeys".
const PluginName = "clankerkeys"

var keyringName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// Target is the keyring an identity points at.
type Target struct {
	Keyring string
	URL     string // server base URL, without a trailing slash
}

// Validate checks the keyring name and URL.
func (t Target) Validate() error {
	if !keyringName.MatchString(t.Keyring) {
		return fmt.Errorf("invalid keyring name %q", t.Keyring)
	}
	u, err := url.Parse(t.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("invalid server URL %q", t.URL)
	}
	return nil
}

// New builds a Target, trimming the URL's trailing slash.
func New(keyring, serverURL string) (Target, error) {
	t := Target{Keyring: keyring, URL: strings.TrimRight(serverURL, "/")}
	return t, t.Validate()
}

// Encode returns the AGE-PLUGIN-CLANKERKEYS-1... identity string.
func (t Target) Encode() string {
	return plugin.EncodeIdentity(PluginName, []byte(t.Keyring+" "+t.URL))
}

// Decode parses the plugin data of an identity (the bech32 payload).
func Decode(data []byte) (Target, error) {
	keyring, u, ok := strings.Cut(string(data), " ")
	if !ok {
		return Target{}, fmt.Errorf("malformed clankerkeys identity")
	}
	return New(keyring, u)
}

// Parse parses a full AGE-PLUGIN-CLANKERKEYS-1... string.
func Parse(s string) (Target, error) {
	name, data, err := plugin.ParseIdentity(strings.TrimSpace(s))
	if err != nil {
		return Target{}, err
	}
	if name != PluginName {
		return Target{}, fmt.Errorf("not a clankerkeys identity (plugin %q)", name)
	}
	return Decode(data)
}

// ReadFile finds the clankerkeys identity in an age identity file.
func ReadFile(path string) (Target, error) {
	f, err := os.Open(path)
	if err != nil {
		return Target{}, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "AGE-PLUGIN-CLANKERKEYS-1") {
			return Parse(line)
		}
	}
	if err := sc.Err(); err != nil {
		return Target{}, err
	}
	return Target{}, fmt.Errorf("%s has no AGE-PLUGIN-CLANKERKEYS-1 identity", path)
}

// WithURLOverride applies CLANKERKEYS_URL, if set.
func (t Target) WithURLOverride() Target {
	if u := os.Getenv("CLANKERKEYS_URL"); u != "" {
		t.URL = strings.TrimRight(u, "/")
	}
	return t
}
