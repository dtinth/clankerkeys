# Working on clankerkeys

This repo holds secrets infrastructure. The rules below exist to make the worst mistakes
hard to make, and each one is backed by a test.

## Layout

- `server/`: Django keyring server (uv, pytest, ruff).
- `cmd/age-plugin-clankerkeys`, `cmd/clankerkeys`: Go binaries; shared code in `internal/`.
- `e2e/`: end-to-end tests with real fnox, the real plugin and the real server.
- `docs/feature-map.md`: every feature and the tests that prove it.

## Checks (all must pass before a PR merges)

```sh
(cd server && uv run ruff check . && uv run ruff format --check . && uv run pytest)
gofmt -l . && go vet ./... && go test ./...
e2e/run-local.sh /path/to/fnox
```

CI also runs the e2e suite against the Docker image, with a real browser approving
sessions, and uploads the screenshots as an artifact.

## Rules

1. **Secrets are typed.** File keys, the master key, keyring private keys, tokens and
   signing keys use the redacted types (`keyrings/secrettypes.py`, `internal/secret`,
   `protocol.SigningKey`). Never turn one into `bytes`/`str` except through an
   `expose_*`/`Expose*` method, and only in the files the call-site tests allow. Adding
   a call site means changing the allowlist in the test, which a reviewer will see.
2. **Never log or store a file key.** Not in logs, audit events, errors or the database.
   `test_file_key_never_reaches_logs_or_database` and the e2e log scan check this.
3. **Corrections become tests or lint.** When a review finds a mistake, add the test or
   ruff rule that would have caught it, in the same PR.
4. **Every feature has a row in `docs/feature-map.md`** with the tests that prove it.
5. **PRs carry evidence:** test output, and screenshots when a page changes.
6. **The signing format is shared.** Python and Go both check `testdata/signing-vector.json`.
   Change both together.
7. **PR titles are conventional commits** (`feat:`, `fix:`, `docs:`…). release-please makes releases from them. Don't push tags or edit `version.txt`/`CHANGELOG.md` by hand.
8. No `print` in server code (ruff T20); use logging, and never log request bodies.
