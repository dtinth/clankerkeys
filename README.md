# clankerkeys

A keyring server for [age](https://age-encryption.org) and [fnox](https://github.com/jdx/fnox),
so AI agents can decrypt the secrets they need without ever holding a private key.

- Secrets stay in your repo as normal age ciphertext (for example in `fnox.toml`).
- Each keyring's private key lives on the server, encrypted with a master key.
- An agent asks for access to a keyring, and you approve that session on a web page.
- After approval, the age plugin sends the server only the small X25519 stanza from each
  ciphertext and gets back the 16-byte file key. The secret value is decrypted on the
  agent's machine; the server never sees it.
- Every unwrap is written to an audit log. File keys are never stored or logged.
- Add your own age key as a second recipient and you can always decrypt offline,
  without the server.

## How it works

```
 agent machine                                   clankerkeys server
 ─────────────                                   ──────────────────
 fnox / age
   └─ age-plugin-clankerkeys ── X25519 stanza ──▶ checks client, session, signature
                             ◀── file key ─────── unwraps with the keyring's key
   decrypts the value locally                     writes an audit event
```

| Thing | What it is | Who creates it |
| --- | --- | --- |
| Keyring | An X25519 key pair. Its public half is an `age1…` recipient. | You, in Django admin or with `create_keyring` |
| Client | One per machine or environment that may ask for access, such as a Claude Code cloud environment. Its credential can only ask for access, never decrypt. | You, in Django admin or with `create_client` |
| Connector | Claude, signed in to this server with OAuth as a [custom connector](#connect-claude-as-a-connector). It can ask for access (it gets two links back), but it can't decrypt or approve. | You, by adding the connector in Claude and pressing Allow |
| Session | One agent's access to one keyring. The CLI makes a fresh Ed25519 key, you approve the request, and every unwrap after that must be signed with that key. | The agent asks; you approve or deny |

A session ends when you deny or revoke it, or when it goes unused for 90 days.

An identity line (`AGE-PLUGIN-CLANKERKEYS-1…`) holds only the server URL and the keyring
name. It is not a secret, so you can commit it.

## Deploy the server

One container, one volume. There is no worker, scheduler or separate database: the
server uses SQLite in WAL mode on the volume.

Image: `ghcr.io/dtinth/clankerkeys` (tags `latest`, `0.1`, `0.1.0`, …) for linux/amd64 and linux/arm64.

### 1. Make a master key

```sh
docker run --rm ghcr.io/dtinth/clankerkeys generate_master_key
```

Keep it safe and separate from database backups. Without it, the keyrings in the
database can't be opened. With it and a copy of the database, anyone can open them.

### 2. Run the container

```sh
docker run -d --name clankerkeys --restart unless-stopped \
  -p 8000:8000 \
  -v clankerkeys-data:/data \
  -e CLANKERKEYS_MASTER_KEY='…' \
  -e CLANKERKEYS_PUBLIC_URL='https://keys.example.com' \
  ghcr.io/dtinth/clankerkeys:0.1.0
```

Put it behind your HTTPS reverse proxy, at the root of a host name. The container runs
migrations on start and serves on port 8000. It runs as uid 10001, so a bind-mounted
directory must be writable by that uid (`chown 10001 ./data`).

Mount `/data` on a named volume or a host directory, as above. The image declares `/data` as
a volume, so without a mount Docker gives each new container an empty anonymous volume: a
redeploy then starts with an empty database, and the keyrings' private keys are gone. In
Dokploy and similar tools, add a volume mount for `/data` before you create any keyring.

| Variable | Required | Default | Meaning |
| --- | --- | --- | --- |
| `CLANKERKEYS_MASTER_KEY` | yes | | 32 random bytes in base64. Encrypts the keyrings' private keys and derives Django's `SECRET_KEY`. |
| `CLANKERKEYS_PUBLIC_URL` | yes | | The URL people and agents use, such as `https://keys.example.com`. Used for approval links, allowed hosts and CSRF. |
| `CLANKERKEYS_GITHUB_CLIENT_ID` | for GitHub sign-in | | Client ID of your GitHub OAuth app. |
| `CLANKERKEYS_GITHUB_CLIENT_SECRET` | for GitHub sign-in | | Client secret of that app. |
| `CLANKERKEYS_ADMIN_GITHUB_USERS` | for GitHub sign-in | | GitHub usernames allowed to sign in, comma-separated, such as `dtinth`. They become superusers. |
| `CLANKERKEYS_ALLOW_PASSWORD_LOGIN` | no | `0` | Set `1` to keep password sign-in while GitHub sign-in is set up, as a fallback. Without GitHub, password sign-in is always on. |
| `CLANKERKEYS_OAUTH_REDIRECT_URIS` | no | `https://claude.ai/api/mcp/auth_callback` | Where the [connector](#connect-claude-as-a-connector) sign-in may send its code, comma-separated. Anything else is refused. |
| `CLANKERKEYS_OAUTH_ALLOW_LOOPBACK` | no | `0` | Set `1` to also allow `http://localhost:PORT/…` and `http://127.0.0.1:PORT/…` callbacks, as Claude Code uses for its own MCP sign-in. |
| `CLANKERKEYS_ALLOWED_HOSTS` | no | | Extra host names, comma-separated. |
| `CLANKERKEYS_DB_PATH` | no | `/data/clankerkeys.sqlite3` | Where the SQLite database lives. |
| `CLANKERKEYS_SESSION_IDLE_DAYS` | no | `90` | A session unused this long is refused and deleted. |
| `CLANKERKEYS_TRUST_X_FORWARDED_PROTO` | no | `1` | Trust `X-Forwarded-Proto` from the reverse proxy. Set `0` when nothing sits in front. |
| `PORT` | no | `8000` | Port inside the container. |
| `GUNICORN_WORKERS` / `GUNICORN_THREADS` | no | `2` / `4` | Web server size. |

`GET /healthz` returns `ok`; the image's Docker health check uses it.

### 3. Set up admin sign-in with GitHub

1. On GitHub, open Settings → Developer settings → OAuth Apps → New OAuth App.
2. Set **Homepage URL** to your `CLANKERKEYS_PUBLIC_URL`, and
   **Authorization callback URL** to `CLANKERKEYS_PUBLIC_URL` followed by
   `/accounts/github/login/callback/`, such as
   `https://keys.example.com/accounts/github/login/callback/`.
3. Make a client secret, and set `CLANKERKEYS_GITHUB_CLIENT_ID`,
   `CLANKERKEYS_GITHUB_CLIENT_SECRET` and `CLANKERKEYS_ADMIN_GITHUB_USERS` on the container.

Open `/admin/` and choose "Sign in with GitHub". Only the listed GitHub usernames get in,
and they become superusers. Accounts are linked by GitHub's numeric id, so renaming a
GitHub account keeps its admin user (update the list with the new name). Taking a name
off the list signs that person out on their next request. Sign-ins and refusals are in
the audit log.

While GitHub sign-in is set up, password sign-in is off, and password users are signed
out. To keep it as a fallback, set `CLANKERKEYS_ALLOW_PASSWORD_LOGIN=1` and create a
password user:

```sh
docker exec -it clankerkeys python manage.py createsuperuser
```

Without the GitHub settings, password sign-in is the only way in, so create a user as above.

Pending requests are listed at `/approve/`.

### 4. Create a keyring and a client

In admin, add a Keyring (its key is made for you, and the page shows its `age1…`
recipient) and a Client (its credential is shown once, right after you save). Or:

```sh
docker exec clankerkeys python manage.py create_keyring my-project
docker exec clankerkeys python manage.py create_client claude-cloud-env
```

Give the client credential (`ckc_…`) to the environment the agent runs in. The CLI and
the plugin send it as `Authorization: Bearer ckc_…`. Either set it as
`CLANKERKEYS_CLIENT_CREDENTIAL`, or have the environment's network proxy add that header
to requests for your server, so the agent never sees it.

Sessions can be revoked in admin (Sessions, then the "Revoke selected sessions" action) or with
`python manage.py revoke_session ID`.

### Back up

Back up the database file. Take a consistent copy with
`docker exec clankerkeys python -c "import sqlite3; s=sqlite3.connect('/data/clankerkeys.sqlite3'); s.backup(sqlite3.connect('/data/backup.sqlite3'))"`,
or stop the container first. Keep the master key in a different place from the backups.

## Use it from an agent

Install [packslip](https://packslip.dev/docs/install/), then install fnox and clankerkeys
with it. packslip checks that each release was signed by its own repository's release
workflow and puts the commands in `~/.local/bin`:

```sh
packslip install github.com/jdx/fnox
packslip install github.com/dtinth/clankerkeys --pin ps1_wkmmqsplmg45vefytbympmrndi
```

This installs both `clankerkeys` and `age-plugin-clankerkeys`. `--pin` makes even the first
install accept only releases signed in this repository; `ps1_wkmmqsplmg45vefytbympmrndi` is
clankerkeys' signer fingerprint, from `packslip pin` on the 0.3.0 release. Releases before 0.3.0 aren't
signed; for those, download the archive for your platform from the
[releases page](https://github.com/dtinth/clankerkeys/releases) and check it against
`checksums.txt`.

### Set up a project (once)

```sh
clankerkeys identity --url https://keys.example.com --keyring my-project > my-project.identity
clankerkeys recipient --identity my-project.identity   # prints age1…
```

`fnox.toml`:

```toml
[providers.keys]
type = "age"
# The keyring, plus your own key so you can always decrypt offline.
recipients = ["age1…keyring…", "age1…yours…"]
default_identity = "keyring"

[providers.keys.identities]
keyring = "my-project.identity"
personal = "~/.config/age/key.txt"   # pick it with FNOX_AGE_IDENTITY=personal
```

`fnox set` only needs the recipients, so encrypting never talks to the server.

### Get access (each agent session)

```sh
clankerkeys request --identity my-project.identity --reason "run the deploy script"
```

It prints an approval link and a verification code, then waits. Open the link, check that
the code on the page matches, and press Approve. The session is saved under
`~/.local/state/clankerkeys/sessions/` (mode 0600). After that, `fnox get`, `fnox exec`
and plain `age -d -i my-project.identity` work.

Other commands: `clankerkeys status`, `wait`, `forget`, `pickup`. Run `clankerkeys` with no
arguments for the full usage. When access is missing, the plugin's error says what to run.

## Connect Claude as a connector

When the agent's environment can't hold a client credential (for example a Claude
session where you can allow hosts but not set environment variables or network secrets),
let Claude ask for access through an MCP connector instead. The connector replaces the
client credential; the CLI and plugin still talk to the server for every unwrap, so the
session needs network access to it.

1. In Claude, add a custom connector with the URL `https://keys.example.com/mcp`
   (your `CLANKERKEYS_PUBLIC_URL` plus `/mcp`). Claude registers itself, sends you to
   this server's consent page (sign in with GitHub first), and you press **Allow**.
2. In a session, Claude calls the `request_access` tool with a keyring name and a reason.
   It gets two links back, and no secret:
   - an **approve link** for you, and
   - a **pickup link**, `https://keys.example.com/pickup#ckp_…`, for the CLI.
3. Claude runs `clankerkeys pickup 'https://keys.example.com/pickup#ckp_…'` on the machine
   that will decrypt. That makes a fresh session key, claims the request with it and prints
   the verification code. No client credential is needed: the pickup link is the
   credential. It works once and expires 15 minutes after the request.
4. Open the approve link, check the verification code matches, and press Approve. The page
   can't approve anything before the pickup, because until then there is no key to approve.

After that, `fnox get` and `age -d` work as with `clankerkeys request`. The connector also
has a `list_keyrings` tool. To cut a connector off, use the **Turn off selected
connectors** action in Django admin (Connectors); its tokens stop working and so do the
sessions it asked for.

The pickup link sits in the conversation, so treat it as a short-lived secret: once the
CLI has used it, it is worthless, and you still check the verification code before you
approve.

The hosts a sandboxed session needs to reach:

| Host | For |
| --- | --- |
| your server, such as `keys.example.com` | `clankerkeys pickup`, `wait` and every unwrap |
| `github.com`, `api.github.com`, `release-assets.githubusercontent.com`, `objects.githubusercontent.com` | downloading packslip and the clankerkeys and fnox releases |
| `packslip.sh`, `packslip.dev` | packslip's install script, if you use it |
| `tuf-repo-cdn.sigstore.dev` | packslip's signature check (Sigstore's trusted root) |

Some sandboxes only let a session call `api.github.com` for repositories attached to it
(Claude's cloud sessions do this). There `packslip install` fails with `HTTP 403 for
https://api.github.com/repos/…`. For clankerkeys, attach the `dtinth/clankerkeys`
repository to the session. For a release you can't attach, such as fnox, download the
archive for your platform and the release's `packslip.sigstore.json` from its releases page
(plain `github.com` downloads still work), then check them before you unpack:

```sh
packslip verify packslip.sigstore.json -a fnox-x86_64-unknown-linux-musl.tar.gz
```

Check that the line it prints names the project's own repository and release workflow.

## Develop

- Server: `cd server && uv sync && uv run pytest && uv run ruff check . && uv run ruff format --check .`
- Go: `go vet ./... && go test ./...`
- End-to-end with real fnox: `e2e/run-local.sh /path/to/fnox`, or against an image with
  `e2e/run-docker.sh IMAGE /path/to/fnox ./bin`. See [e2e/README.md](e2e/README.md).
- What each feature is and where it's tested: [docs/feature-map.md](docs/feature-map.md).
- Rules for changing the code: [AGENTS.md](AGENTS.md).

Releases: PRs are squash-merged with a [conventional commit](https://www.conventionalcommits.org)
title (`feat: …`, `fix: …`), which CI checks. [release-please](https://github.com/googleapis/release-please)
keeps a release PR open that bumps `version.txt` and `CHANGELOG.md`. Merging it creates
the `vX.Y.Z` tag and GitHub release, and the same workflow pushes the image, attaches
the binaries, signs them with [packslip](https://packslip.dev) (`packslip.sigstore.json`)
and then installs the release with `packslip install` to check it. Nobody pushes tags by hand.

## License

MIT
