// Command clankerkeys asks a clankerkeys server for access to a keyring and manages
// the saved sessions that age-plugin-clankerkeys uses.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/dtinth/clankerkeys/internal/api"
	"github.com/dtinth/clankerkeys/internal/identity"
	"github.com/dtinth/clankerkeys/internal/pickup"
	"github.com/dtinth/clankerkeys/internal/protocol"
	"github.com/dtinth/clankerkeys/internal/session"
)

var version = "dev"

const usage = `clankerkeys: ask a keyring server for access and manage saved sessions.

Usage:
  clankerkeys identity  --url URL --keyring NAME          print an age identity line
  clankerkeys recipient TARGET                            print the keyring's age1... recipient
  clankerkeys request   TARGET --reason TEXT [--no-wait] [--new] [--timeout 15m]
  clankerkeys pickup    PICKUP_URL [--identity FILE] [--no-wait] [--timeout 15m]
                                                          claim a request made through
                                                          the MCP connector
  clankerkeys wait      TARGET [--timeout 15m]            wait for approval
  clankerkeys status    [TARGET]                          show saved sessions
  clankerkeys forget    TARGET                            delete the saved session
  clankerkeys version

TARGET is either --identity FILE (an identity file with an AGE-PLUGIN-CLANKERKEYS-1
line) or --url URL --keyring NAME.

PICKUP_URL is the https://SERVER/pickup#ckp_... link the request_access tool of the
clankerkeys MCP connector returns. It is the only credential pickup needs (no client
credential), works once, and expires 15 minutes after the request. With --identity,
pickup checks that the link is for that identity's keyring and server.

Environment:
  CLANKERKEYS_CLIENT_CREDENTIAL  sent as "Authorization: Bearer ..." (leave unset when
                                 a network proxy adds the header)
  CLANKERKEYS_URL                overrides the server URL in identities
  CLANKERKEYS_SESSION_DIR        where sessions are saved

Exit codes: 0 ok, 1 error, 2 denied/revoked/expired, 3 still pending after --timeout.
`

type exitError struct {
	code int
	msg  string
}

func (e exitError) Error() string { return e.msg }

func main() {
	api.Version = version
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		var ee exitError
		code := 1
		if errors.As(err, &ee) {
			code = ee.code
		}
		fmt.Fprintln(os.Stderr, "clankerkeys:", err)
		os.Exit(code)
	}
}

type targetFlags struct{ identityFile, url, keyring *string }

func addTarget(fs *flag.FlagSet) targetFlags {
	return targetFlags{
		identityFile: fs.String("identity", "", "identity file with an AGE-PLUGIN-CLANKERKEYS-1 line"),
		url:          fs.String("url", "", "server URL"),
		keyring:      fs.String("keyring", "", "keyring name"),
	}
}

func (f targetFlags) resolve() (identity.Target, error) {
	var t identity.Target
	var err error
	switch {
	case *f.identityFile != "":
		t, err = identity.ReadFile(*f.identityFile)
	case *f.url != "" || *f.keyring != "":
		t, err = identity.New(*f.keyring, *f.url)
	default:
		return t, errors.New("give --identity FILE, or --url and --keyring")
	}
	if err != nil {
		return t, err
	}
	return t.WithURLOverride(), nil
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stdout, usage)
		return nil
	}
	cmd, args := args[0], args[1:]
	fs := flag.NewFlagSet("clankerkeys "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	target := addTarget(fs)
	switch cmd {
	case "version", "--version":
		fmt.Fprintln(stdout, "clankerkeys", version)
		return nil
	case "identity":
		if err := fs.Parse(args); err != nil {
			return err
		}
		t, err := identity.New(*target.keyring, *target.url)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "# clankerkeys keyring %q at %s (no secret in this line)\n%s\n",
			t.Keyring, t.URL, t.Encode())
		return nil
	case "recipient":
		if err := fs.Parse(args); err != nil {
			return err
		}
		t, err := target.resolve()
		if err != nil {
			return err
		}
		r, err := api.New(t.URL).Recipient(t.Keyring)
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, r)
		return nil
	case "request":
		reason := fs.String("reason", "", "why this session needs the keyring (shown to the approver)")
		noWait := fs.Bool("no-wait", false, "print the approval link and exit")
		fresh := fs.Bool("new", false, "ask again even if a usable session is saved")
		timeout := fs.Duration("timeout", 15*time.Minute, "how long to wait for approval")
		if err := fs.Parse(args); err != nil {
			return err
		}
		t, err := target.resolve()
		if err != nil {
			return err
		}
		return request(t, *reason, !*noWait, *fresh, *timeout, stdout)
	case "pickup":
		noWait := fs.Bool("no-wait", false, "print the approval link and exit")
		timeout := fs.Duration("timeout", 15*time.Minute, "how long to wait for approval")
		// Accept the link before or after the flags.
		var link string
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			link, args = args[0], args[1:]
		}
		if err := fs.Parse(args); err != nil {
			return err
		}
		if link == "" && fs.NArg() > 0 {
			link = fs.Arg(0)
		}
		if link == "" {
			return errors.New("give the pickup link: clankerkeys pickup 'https://SERVER/pickup#ckp_...'")
		}
		return claim(link, *target.identityFile, !*noWait, *timeout, stdout)
	case "wait":
		timeout := fs.Duration("timeout", 15*time.Minute, "how long to wait for approval")
		if err := fs.Parse(args); err != nil {
			return err
		}
		t, err := target.resolve()
		if err != nil {
			return err
		}
		sess, err := session.Load(t)
		if err != nil {
			return noSession(t, err)
		}
		return wait(sess, *timeout, stdout)
	case "status":
		if err := fs.Parse(args); err != nil {
			return err
		}
		return status(target, stdout)
	case "forget":
		if err := fs.Parse(args); err != nil {
			return err
		}
		t, err := target.resolve()
		if err != nil {
			return err
		}
		if err := session.Delete(t); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "forgot the session for keyring %q at %s\n", t.Keyring, t.URL)
		return nil
	default:
		return fmt.Errorf("unknown command %q (see clankerkeys help)", cmd)
	}
}

func noSession(t identity.Target, err error) error {
	if errors.Is(err, session.ErrNotFound) {
		return fmt.Errorf("no saved session for keyring %q at %s: run clankerkeys request (or clankerkeys pickup) first",
			t.Keyring, t.URL)
	}
	return err
}

func request(t identity.Target, reason string, doWait, fresh bool, timeout time.Duration, out io.Writer) error {
	if strings.TrimSpace(reason) == "" {
		return errors.New("--reason is required: say why this session needs the keyring")
	}
	client := api.New(t.URL)
	if !fresh {
		if sess, err := session.Load(t); err == nil {
			info, err := client.Current(api.Signer{Key: sess.Key, Token: sess.Token})
			switch {
			case err == nil && info.Status == "approved":
				fmt.Fprintf(out, "Already approved: this session can use keyring %q.\n", t.Keyring)
				return nil
			case err == nil && info.Status == "pending":
				printPending(out, info)
				if !doWait {
					return nil
				}
				return wait(sess, timeout, out)
			}
			// Denied, revoked, expired or unknown: ask again below.
		}
	}
	key, err := protocol.GenerateSigningKey()
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	info, token, err := client.CreateSession(key, t.Keyring, reason, host)
	if err != nil {
		return err
	}
	if info.VerificationCode != protocol.VerificationCode(key.Public()) {
		return errors.New("server returned a verification code that does not match this session key")
	}
	sess := session.Session{Target: t, SessionID: info.SessionID, Token: token, Key: key,
		VerificationCode: info.VerificationCode, CreatedAt: time.Now().UTC()}
	if _, err := session.Save(sess); err != nil {
		return err
	}
	printPending(out, info)
	if !doWait {
		return nil
	}
	return wait(sess, timeout, out)
}

func claim(raw, identityFile string, doWait bool, timeout time.Duration, out io.Writer) error {
	link, err := pickup.Parse(raw)
	if err != nil {
		return err
	}
	var want *identity.Target
	if identityFile != "" {
		t, err := identity.ReadFile(identityFile)
		if err != nil {
			return err
		}
		t = t.WithURLOverride()
		if t.URL != link.ServerURL {
			return fmt.Errorf("the pickup link is for %s, but %s points at %s", link.ServerURL, identityFile, t.URL)
		}
		want = &t
	}
	key, err := protocol.GenerateSigningKey()
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	info, token, err := api.New(link.ServerURL).Pickup(key, link.Code, host)
	if err != nil {
		switch {
		case api.IsCode(err, "pickup_used"), api.IsCode(err, "pickup_expired"),
			api.IsCode(err, "invalid_pickup_code"), api.IsCode(err, "session_denied"),
			api.IsCode(err, "session_revoked"):
			return exitError{2, err.Error() + " (the request_access tool makes a new request)"}
		}
		return err
	}
	if info.VerificationCode != protocol.VerificationCode(key.Public()) {
		return errors.New("server returned a verification code that does not match this session key")
	}
	t, err := identity.New(info.Keyring, link.ServerURL)
	if err != nil {
		return err
	}
	if want != nil && want.Keyring != t.Keyring {
		// Claimed, but not for the keyring this identity needs: keep it anyway, under its
		// own keyring, and say so.
		fmt.Fprintf(out, "Note: this request is for keyring %q, but %s uses keyring %q.\n",
			t.Keyring, identityFile, want.Keyring)
	}
	sess := session.Session{Target: t, SessionID: info.SessionID, Token: token, Key: key,
		VerificationCode: info.VerificationCode, CreatedAt: time.Now().UTC()}
	if _, err := session.Save(sess); err != nil {
		return err
	}
	printPending(out, info)
	if !doWait {
		return nil
	}
	return wait(sess, timeout, out)
}

func printPending(out io.Writer, info api.SessionInfo) {
	fmt.Fprintf(out, "Access to keyring %q needs approval.\n", info.Keyring)
	fmt.Fprintf(out, "Approve at: %s\n", info.ApproveURL)
	fmt.Fprintf(out, "Verification code: %s\n", info.VerificationCode)
}

func wait(sess session.Session, timeout time.Duration, out io.Writer) error {
	client := api.New(sess.Target.URL)
	signer := api.Signer{Key: sess.Key, Token: sess.Token}
	deadline := time.Now().Add(timeout)
	for {
		info, err := client.Current(signer)
		if err != nil {
			if api.IsCode(err, "session_expired") || api.IsCode(err, "invalid_session_token") {
				return exitError{2, err.Error()}
			}
			return err
		}
		switch info.Status {
		case "approved":
			fmt.Fprintf(out, "Approved: this session can now use keyring %q.\n", info.Keyring)
			return nil
		case "denied", "revoked":
			return exitError{2, fmt.Sprintf("access to keyring %q was %s", info.Keyring, info.Status)}
		}
		if time.Now().After(deadline) {
			return exitError{3, fmt.Sprintf("still waiting for approval at %s (code %s)",
				info.ApproveURL, info.VerificationCode)}
		}
		time.Sleep(2 * time.Second)
	}
}

func status(target targetFlags, out io.Writer) error {
	var paths []string
	if *target.identityFile != "" || *target.url != "" || *target.keyring != "" {
		t, err := target.resolve()
		if err != nil {
			return err
		}
		p, err := session.Path(t)
		if err != nil {
			return err
		}
		paths = []string{p}
	} else {
		var err error
		if paths, err = session.List(); err != nil {
			return err
		}
	}
	if len(paths) == 0 {
		fmt.Fprintln(out, "No saved sessions.")
		return nil
	}
	for _, p := range paths {
		sess, err := session.LoadFile(p)
		if errors.Is(err, session.ErrNotFound) {
			fmt.Fprintf(out, "%s: no saved session\n", p)
			continue
		} else if err != nil {
			fmt.Fprintf(out, "%s: %v\n", p, err)
			continue
		}
		info, err := api.New(sess.Target.URL).Current(api.Signer{Key: sess.Key, Token: sess.Token})
		state := info.Status
		if err != nil {
			state = err.Error()
		}
		fmt.Fprintf(out, "%s at %s: %s (session %s, code %s)\n",
			sess.Target.Keyring, sess.Target.URL, state, sess.SessionID, sess.VerificationCode)
	}
	return nil
}
