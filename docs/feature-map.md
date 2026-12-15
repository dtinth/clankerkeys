# Feature map

Each feature, where it lives, and the tests that prove it. Server unit tests are in
`server/keyrings/tests/`, Go tests sit next to their package, and end-to-end tests (real
fnox, real plugin, real server in Docker) are in `e2e/test_e2e.py` and
`e2e/test_e2e_connector.py`.

When you add or change a feature, update its row. A row without a test is a bug.

## Encrypting and decrypting

| Feature | Code | Tests |
| --- | --- | --- |
| Encrypting needs no server: fnox uses the keyring's `age1…` recipient | (plain age) | e2e `test_set_encrypts_locally_without_the_server` |
| Identity line `AGE-PLUGIN-CLANKERKEYS-1…` holds the URL and keyring name, no secret | `internal/identity` | `internal/identity/identity_test.go` |
| Plugin sends only X25519 stanzas, gets the file key back | `cmd/age-plugin-clankerkeys`, `internal/api` | e2e `test_get_and_exec_with_approved_session`, `test_plain_age_cli_uses_the_plugin_too` |
| Server unwraps the stanza meant for its keyring and skips the rest | `keyrings/agecrypto.py` `unwrap_x25519` | `test_crypto.py`, `test_api.py::test_unwrap_picks_the_stanza_for_this_keyring`, `test_interop_with_age_cli` |
| Ciphertext for another keyring: "no identity matched", not an error | `views.unwrap` (`no_matching_stanza`), plugin maps it to `ErrIncorrectIdentity` | `test_api.py::test_no_matching_stanza`, e2e `test_ciphertext_of_another_keyring_does_not_decrypt` |
| A personal age key as second recipient decrypts offline | (plain age) | e2e `test_personal_key_decrypts_offline` |

## Access control

| Feature | Code | Tests |
| --- | --- | --- |
| Client credential (`ckc_…`, stored as a hash) is required for every API call | `api.authenticate_client` | `test_api.py::test_client_credential_required`, `test_inactive_client`; e2e `test_missing_client_credential`, `test_wrong_client_credential` |
| A client credential alone can't unwrap | `api.authenticate_session` | `test_api.py::test_client_credential_alone_cannot_unwrap` |
| Session request proves possession of its Ed25519 key | `views.create_session` | `test_api.py::test_request_needs_proof_of_key` |
| Every session request is signed (method, path, time, body hash), within 5 minutes | `api.verify_request_signature`, `internal/protocol` | `test_signature_from_another_key`, `test_old_timestamp`, `test_signature_covers_the_body`, `test_signing_vector.py` + `protocol_test.go` (shared vector in `testdata/`); e2e `test_wrong_session_key` |
| Session token (`cks_…`, stored as a hash) belongs to one client | `api.authenticate_session` | `test_wrong_session_token`, `test_session_token_of_another_client`; e2e `test_wrong_session_token` |
| A session works for its own keyring only | `views.unwrap` (`wrong_keyring`) | `test_api.py::test_wrong_keyring`; e2e `test_session_for_another_keyring_is_refused` |
| Pending sessions are refused | `views.unwrap` (`session_pending`) | `test_full_flow_request_approve_unwrap`; e2e `test_pending_session_is_refused` |
| Approval page: login plus the `approve_session` permission; shows client, keyring, reason and verification code | `views.approve`, `templates/keyrings/approve.html` | `test_approval_page_needs_login_and_permission`; e2e `test_approve_on_the_approval_page` (screenshots) |
| A decision is final; a pending request expires after 24 hours | `views.approve` | `test_decided_session_cannot_be_redecided`, `test_expired_pending_request_cannot_be_approved` |
| Denied sessions are refused, CLI exits 2 | `views.unwrap`, `cmd/clankerkeys` | `test_api.py::test_denied`; e2e `test_denied_session` |
| Revoke in admin or with `revoke_session` | `admin.SessionAdmin.revoke`, `management/commands/revoke_session.py` | `test_api.py::test_revoked`; e2e `test_revoked_session` |
| Sessions unused for 90 days are refused and deleted; others are purged on the way | `Session.is_stale`, `api.purge_stale_sessions` | `test_stale_session_is_refused_and_deleted`, `test_used_session_stays_fresh`, `test_purge_deletes_other_stale_sessions`; e2e `test_stale_session_is_refused_and_deleted` |

## MCP connector

| Feature | Code | Tests |
| --- | --- | --- |
| OAuth discovery: protected resource and authorization server metadata; `/mcp` without a token answers 401 pointing at them | `keyrings/oauth.py` | `test_oauth.py::test_discovery_documents`, `test_mcp_without_a_token_points_to_the_metadata`, `test_mcp.py::test_mcp_needs_a_bearer_token` |
| Dynamic client registration only for allowed redirect URIs (`CLANKERKEYS_OAUTH_REDIRECT_URIS`, loopback only when turned on) | `oauth.register`, `oauth.redirect_uri_allowed` | `test_only_allowed_redirect_uris_can_register`, `test_loopback_redirects_when_turned_on` |
| Consent page: signed in, `approve_session` permission, CSRF; unknown client or redirect is shown as an error, never redirected | `oauth.authorize`, `templates/keyrings/oauth_consent.html` | `test_full_connect_flow`, `test_consent_needs_the_approve_permission`, `test_consent_post_needs_csrf`, `test_unknown_client_or_redirect_is_shown_not_redirected`, `test_bad_authorization_requests_go_back_with_an_error`, `test_deny_on_the_consent_page`; e2e `test_claude_connects_with_oauth` (screenshot) |
| PKCE S256 required; codes work once, for their own client and redirect, for 10 minutes; a wrong verifier burns the code | `oauth.token` | `test_wrong_verifier_burns_the_code`, `test_code_works_once_and_expires`, `test_code_of_another_client_or_redirect_is_refused`, `test_unknown_client_at_the_token_endpoint` |
| Access tokens (`ckat_…`, 1 hour) and rotating refresh tokens (`ckrt_…`), stored as hashes | `oauth._issue_tokens`, `models.OAuthToken` | `test_refresh_tokens_rotate`, `test_refresh_token_of_another_client_is_refused`, `test_expired_access_token` |
| Turning a connector off in admin ends its tokens and its sessions | `admin.ConnectorAdmin.deactivate`, `api.authenticate_session` | `test_turned_off_connector_loses_its_tokens`, `test_mcp.py::test_turning_off_the_connector_stops_its_sessions`; e2e `test_turning_off_the_connector_stops_its_sessions` |
| MCP over streamable HTTP (JSON responses): `initialize`, `ping`, `tools/list`, `tools/call`; notifications get 202; POST only; a foreign `Origin` is refused | `keyrings/mcp.py` | `test_mcp.py::test_initialize_lists_tools`, `test_notifications_get_202`, `test_unknown_method`, `test_get_is_not_allowed`, `test_foreign_origin_is_refused`, `test_bad_json` |
| `request_access` returns an approve link and a one-time pickup link, never a token or key | `mcp.request_access` | `test_request_access_returns_two_links_and_no_secret`, `test_unknown_keyring_is_a_tool_error`, `test_reason_is_required`; e2e `test_request_access_returns_two_links` |
| The pickup link is the only credential the CLI needs; it works once and expires 15 minutes after the request; the claim is signed by the new session key | `views.pickup`, `Session.pickup_expired`, `internal/pickup`, `clankerkeys pickup` | `test_full_flow_without_client_credential`, `test_pickup_works_once`, `test_pickup_expires_after_15_minutes`, `test_pickup_needs_a_signature_from_the_key`, `test_unknown_pickup_code`, `test_denied_before_pickup`, `internal/pickup/pickup_test.go`, `cmd/clankerkeys/pickup_test.go`; e2e `test_pickup_without_a_client_credential`, `test_pickup_link_works_once` |
| The approval page can't approve before pickup; it waits and shows the verification code after | `views.approve`, `templates/keyrings/approve.html` | `test_full_flow_without_client_credential`, `test_picked_up_request_waits_longer_than_15_minutes`; e2e `test_request_access_returns_two_links`, `test_approve_and_decrypt` (screenshots) |
| Connector sessions ignore any `Authorization` header; client sessions still need their credential | `api.authenticate_session` | `test_any_authorization_header_is_ignored_for_connector_sessions`, `test_client_sessions_still_need_their_credential` |
| Unpicked requests, expired codes and tokens, and unused registrations are purged | `api.purge_stale_sessions`, `api.purge_expired_oauth` | `test_unpicked_requests_are_purged_after_15_minutes`, `test_unused_registrations_and_expired_tokens_are_purged` |
| No pickup code, session token or access token in logs or the database | `Session.pickup_hash`, `OAuthToken.token_hash`, pickup code in the URL fragment | `test_request_access_returns_two_links_and_no_secret`; e2e `test_pickup_code_and_tokens_never_reach_logs_or_database` |

## Admin sign-in

| Feature | Code | Tests |
| --- | --- | --- |
| Sign in with GitHub; only `CLANKERKEYS_ADMIN_GITHUB_USERS` (any case) get in, as superusers | `keyrings/github_auth.py` | `test_github_auth.py::test_listed_github_user_signs_in_as_superuser`, `test_unlisted_github_user_is_refused`, `test_username_match_ignores_case` |
| Linked by GitHub's numeric id, so a rename keeps the same user | `github_auth._user_for`, `models.GitHubAccount` | `test_same_github_id_keeps_the_same_user_after_a_rename` |
| OAuth state checked once per sign-in; bad codes refused; `next` stays on this site | `github_auth.github_start` / `github_callback` | `test_wrong_state_is_refused`, `test_callback_without_starting_is_refused`, `test_bad_code_is_refused`, `test_next_cannot_leave_the_site` |
| Removing a name from the list signs them out on the next request | `github_auth.AdminSignInPolicyMiddleware` | `test_removed_user_is_signed_out_on_next_request` |
| Password sign-in is off while GitHub is set up, unless `CLANKERKEYS_ALLOW_PASSWORD_LOGIN=1`; always on without GitHub | `github_auth.login_page`, middleware | `test_password_sign_in_is_off_while_github_is_set_up`, `test_password_user_is_signed_out_once_github_is_set_up`, `test_password_sign_in_can_be_kept_as_a_fallback`, `test_without_github_password_sign_in_works` |
| Sign-ins and refusals are audit events | `github_auth.github_callback` | same tests check the events |
| Half-set GitHub settings stop the server; an empty user list warns | `keyrings/checks.py` | `test_system_checks` |

## Keeping secrets secret

| Feature | Code | Tests |
| --- | --- | --- |
| File keys, the master key and keyring keys are types that refuse to print, pickle or serialize | `keyrings/secrettypes.py`, `internal/secret`, `protocol.SigningKey` | `test_secret_hygiene.py::test_secret_types_refuse_to_show_themselves`, `internal/secret/secret_test.go` |
| Raw secret bytes are reachable only through `expose_*` / `Expose*`, called only from an allowlist of files | same | `test_exposure_methods_are_only_called_where_allowed`, `internal/secret/callsites_test.go` |
| No file key or secret value in logs or the database | `views.unwrap`, `api.audit` | `test_file_key_never_reaches_logs_or_database`; e2e `test_file_keys_and_values_never_reach_logs_or_database` |
| Keyring private keys are sealed with a key derived from the master key, bound to the recipient | `agecrypto.seal_scalar` / `open_scalar`, `masterkey.py` | `test_crypto.py::test_seal_roundtrip_and_binding`, `test_master_key_validation` |
| The server refuses to start without a master key or public URL | `keyrings/checks.py` | system checks, run on every start |
| Saved sessions are files with mode 0600 | `internal/session` | `internal/session/session_test.go` |

## Audit

| Feature | Code | Tests |
| --- | --- | --- |
| Every unwrap, allowed or not, and every request, decision, revoke and expiry is an audit event | `api.audit`, `models.AuditEvent` | `test_every_unwrap_is_audited`; e2e `test_get_and_exec_with_approved_session` counts events |
| Audit log is read-only in admin | `admin.AuditEventAdmin` | e2e `test_audit_log_screenshot` |

## Operations

| Feature | Code | Tests |
| --- | --- | --- |
| One container: migrate on start, gunicorn, static files from whitenoise, `/healthz` | `Dockerfile`, `docker-entrypoint.sh` | `test_healthz`; CI e2e runs against the built image |
| SQLite in WAL mode on the `/data` volume | `settings.py` | CI e2e |
| Releases: release-please opens a release PR from conventional commits; merging it tags, then the same run pushes the multi-arch image and attaches binaries | `release-please-config.json`, `.github/workflows/release.yml` | CI checks PR titles; the release run tests Go and runs the Linux binary |
| Signed install: the release run signs the archives with packslip (signing job has read-only release access; a separate job uploads `packslip.sigstore.json`), so `packslip install github.com/dtinth/clankerkeys` installs both commands | `.github/workflows/release.yml`, `.github/workflows/check-install.yml`, `.github/scripts/install-packslip.sh` | The release run's "Check packslip install" job (also runnable by hand for any version) installs the new release with packslip, runs both commands and prints the signer fingerprint |
| fnox in CI comes from jdx/fnox's signed release via `packslip install`, not a source build | `.github/workflows/ci.yml` | e2e job |

## Known limits

- The audit log grows forever. Nothing prunes it yet.
- Only classic X25519 age recipients are supported (no post-quantum or SSH recipients).
- One master key; rotating it isn't built in yet.
- Approval is by a person on the web page; there is no notification when a request arrives.
- GitHub sign-in is tested with GitHub's two endpoints faked; CI can't sign in to real GitHub.
