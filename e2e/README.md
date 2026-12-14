# End-to-end tests

Real fnox, real `age-plugin-clankerkeys` and `clankerkeys` binaries, and a real server.
CI runs them against the Docker image (see `.github/workflows/ci.yml`); `run-local.sh`
runs them against a development server.

Each test is one case from the feature map (`docs/feature-map.md`): pending, approved,
denied, revoked and stale sessions, wrong and missing credentials, the wrong keyring,
the personal key decrypting offline, and no file key or secret in the server's logs or
database. With `CK_E2E_BROWSER=1` the approval happens in Chromium and screenshots are
saved to `artifacts/`.
