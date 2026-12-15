// Package pickup parses the pickup links a clankerkeys MCP connector hands out.
//
// A pickup link is {server}/pickup#ckp_... . The code sits in the fragment so it never
// reaches a server log; it is the only credential the CLI needs to claim the request,
// and it works once, within 15 minutes of the request.
package pickup

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/dtinth/clankerkeys/internal/secret"
)

// CodePrefix starts every pickup code.
const CodePrefix = "ckp_"

// Link is a parsed pickup link.
type Link struct {
	ServerURL string      // base URL, without a trailing slash
	Code      secret.Text // the one-time pickup code
}

// Parse reads a pickup link. Plain http is allowed only for loopback hosts.
func Parse(raw string) (Link, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return Link{}, errors.New("not a pickup link: expected https://SERVER/pickup#ckp_...")
	}
	code := u.Fragment
	if !strings.HasPrefix(code, CodePrefix) || len(code) <= len(CodePrefix) {
		return Link{}, errors.New("the pickup link has no code after # (copy the whole link)")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopback(u.Hostname()) {
			return Link{}, fmt.Errorf("refusing a plain http pickup link for %s; it must be https", u.Host)
		}
	default:
		return Link{}, fmt.Errorf("unsupported scheme %q in the pickup link", u.Scheme)
	}
	if u.User != nil || u.RawQuery != "" {
		return Link{}, errors.New("the pickup link must not have a user or a query")
	}
	path := strings.TrimRight(u.EscapedPath(), "/")
	base, ok := strings.CutSuffix(path, "/pickup")
	if !ok {
		return Link{}, errors.New("not a pickup link: its path must end in /pickup")
	}
	return Link{
		ServerURL: u.Scheme + "://" + u.Host + base,
		Code:      secret.NewText(code),
	}, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
