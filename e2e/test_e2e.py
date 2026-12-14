"""End to end: real fnox, real age plugin, real CLI, real server (in CI: the Docker image).

The tests run in file order and share one server, like a person using it over a day.
"""

import base64
import json
import shutil
import subprocess

import pytest

import harness as h

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    h.create_admin()
    alpha = h.manage("create_keyring", "e2e-alpha").strip()
    beta = h.manage("create_keyring", "e2e-beta").strip()
    credential = h.manage("create_client", f"e2e-{tmp_path_factory.getbasetemp().name}").strip()
    root = tmp_path_factory.mktemp("ws")
    ws = h.Workspace(root, credential)
    personal_key = root / "personal.key"
    subprocess.run(["age-keygen", "-o", str(personal_key)], check=True, capture_output=True)
    personal = subprocess.run(["age-keygen", "-y", str(personal_key)], check=True,
                              capture_output=True, text=True).stdout.strip()
    for name in ("e2e-alpha", "e2e-beta"):
        out = ws.ck("identity", "--url", h.URL, "--keyring", name)
        assert out.code == 0, out
        (ws.project / f"{name}.identity").write_text(out.out)
    (ws.project / "fnox.toml").write_text(f"""
[providers.alpha]
type = "age"
recipients = ["{alpha}", "{personal}"]
default_identity = "keyring"

[providers.alpha.identities]
keyring = "e2e-alpha.identity"
personal = "{personal_key}"

[providers.beta]
type = "age"
recipients = ["{beta}"]
key_file = "e2e-beta.identity"
""")
    approver = h.make_approver()
    yield {"ws": ws, "alpha": alpha, "beta": beta, "credential": credential,
           "personal_key": personal_key, "approver": approver, "state": {}}
    approver.close()


def unwrap_events(kind="unwrap"):
    return [e for e in h.audit_events() if e["kind"] == kind]


def request(ws, keyring, reason="e2e test", *extra):
    out = ws.ck("request", "--identity", f"{keyring}.identity", "--reason", reason,
                "--no-wait", *extra)
    assert out.code == 0, out
    return h.parse_request_output(out.out)


def test_set_encrypts_locally_without_the_server(env):
    ws = env["ws"]
    before = len(h.audit_events())
    for name, value in [("DB_PASSWORD", "dummy-db-pass-1"), ("API_KEY", "dummy-api-key-2")]:
        out = ws.fnox("set", name, value, "--provider", "alpha")
        assert out.code == 0, out
    assert len(h.audit_events()) == before


def test_get_without_a_session_says_what_to_do(env):
    out = env["ws"].fnox("get", "DB_PASSWORD")
    assert out.code != 0
    assert "clankerkeys request" in out.err, out


def test_pending_session_is_refused(env):
    ws = env["ws"]
    url, code = request(ws, "e2e-alpha", "e2e: read DB_PASSWORD for the staging deploy")
    env["state"]["alpha"] = (url, code)
    out = ws.fnox("get", "DB_PASSWORD")
    assert out.code != 0 and "waiting for approval" in out.err, out
    assert unwrap_events()[-1]["outcome"] == "session_pending"


def test_approve_on_the_approval_page(env):
    ws = env["ws"]
    url, code = env["state"]["alpha"]
    env["approver"].decide(url, code, "approve", shot="approval")
    out = ws.ck("wait", "--identity", "e2e-alpha.identity", "--timeout", "10s")
    assert out.code == 0 and "Approved" in out.out, out
    status = ws.ck("status")
    assert "e2e-alpha" in status.out and "approved" in status.out, status


def test_get_and_exec_with_approved_session(env):
    ws = env["ws"]
    before = len(unwrap_events())
    out = ws.fnox("get", "DB_PASSWORD")
    assert (out.code, out.out.strip()) == (0, "dummy-db-pass-1"), out
    out = ws.fnox("exec", "--", "sh", "-c", 'echo "$DB_PASSWORD $API_KEY"')
    assert out.out.strip() == "dummy-db-pass-1 dummy-api-key-2", out
    events = unwrap_events()[before:]
    assert [e["outcome"] for e in events] == ["ok", "ok", "ok"]
    assert all(e["allowed"] and e["keyring_name"] == "e2e-alpha" for e in events)


def test_plain_age_cli_uses_the_plugin_too(env):
    ws = env["ws"]
    raw = base64.b64decode(ws.secret_value("DB_PASSWORD"))
    res = subprocess.run(["age", "-d", "-i", str(ws.project / "e2e-alpha.identity")], input=raw,
                         capture_output=True, env=ws.env)
    assert res.stdout == b"dummy-db-pass-1", res.stderr


def test_personal_key_decrypts_offline(env):
    ws = env["ws"]
    before = len(h.audit_events())
    out = ws.fnox("get", "DB_PASSWORD", env={"FNOX_AGE_IDENTITY": "personal",
                                             "CLANKERKEYS_URL": "http://127.0.0.1:9"},
                  unset=["CLANKERKEYS_CLIENT_CREDENTIAL"])
    assert (out.code, out.out.strip()) == (0, "dummy-db-pass-1"), out
    assert len(h.audit_events()) == before


def test_missing_client_credential(env):
    out = env["ws"].fnox("get", "DB_PASSWORD", unset=["CLANKERKEYS_CLIENT_CREDENTIAL"])
    assert out.code != 0 and "missing_client_credential" in out.err, out


def test_wrong_client_credential(env):
    out = env["ws"].fnox("get", "DB_PASSWORD",
                         env={"CLANKERKEYS_CLIENT_CREDENTIAL": "ckc_wrong"})
    assert out.code != 0 and "invalid_client_credential" in out.err, out


def tampered_sessions(env, tmp_path, change):
    """A copy of the session directory with each session file edited by change(dict)."""
    src = env["ws"].root / "sessions"
    dst = tmp_path / "sessions"
    shutil.copytree(src, dst)
    for path in dst.glob("*.json"):
        data = json.loads(path.read_text())
        change(data)
        path.write_text(json.dumps(data))
    return str(dst)


def test_wrong_session_token(env, tmp_path):
    d = tampered_sessions(env, tmp_path, lambda s: s.update(token="cks_not-the-token"))
    out = env["ws"].fnox("get", "DB_PASSWORD", env={"CLANKERKEYS_SESSION_DIR": d})
    assert out.code != 0 and "invalid_session_token" in out.err, out


def test_wrong_session_key(env, tmp_path):
    other_seed = base64.b64encode(b"\x07" * 32).decode()
    d = tampered_sessions(env, tmp_path, lambda s: s.update(private_key_seed=other_seed))
    out = env["ws"].fnox("get", "DB_PASSWORD", env={"CLANKERKEYS_SESSION_DIR": d})
    assert out.code != 0 and "bad_signature" in out.err, out


def test_session_for_another_keyring_is_refused(env, tmp_path):
    """Alpha's session used against beta's keyring: the server refuses (wrong_keyring)."""
    ws = env["ws"]
    beta_ct = ws.fnox("set", "BETA_SECRET", "dummy-beta", "--provider", "beta")
    assert beta_ct.code == 0, beta_ct
    d = tmp_path / "sessions"
    data = json.loads(ws.session_files()[0].read_text())
    assert data["keyring"] == "e2e-alpha"
    status = ws.ck("status", "--identity", "e2e-beta.identity",
                   env={"CLANKERKEYS_SESSION_DIR": str(d)})
    beta_path = status.out.split(": no saved session")[0]
    d.mkdir()
    with open(beta_path, "w") as f:
        json.dump(data, f)
    out = ws.fnox("get", "BETA_SECRET", env={"CLANKERKEYS_SESSION_DIR": str(d)})
    assert out.code != 0 and "wrong_keyring" in out.err, out


def test_ciphertext_of_another_keyring_does_not_decrypt(env):
    """Beta's approved session can't unwrap alpha's ciphertext: no identity matches."""
    ws = env["ws"]
    url, code = request(ws, "e2e-beta")
    env["approver"].decide(url, code, "approve")
    ok = ws.fnox("get", "BETA_SECRET")
    assert (ok.code, ok.out.strip()) == (0, "dummy-beta"), ok
    toml = ws.project / "fnox.toml"
    original = toml.read_text()
    toml.write_text(original + f'\nALPHA_AS_BETA = {{ provider = "beta", value = '
                    f'"{ws.secret_value("DB_PASSWORD")}" }}\n')
    try:
        out = ws.fnox("get", "ALPHA_AS_BETA")
        assert out.code != 0, out
        assert "dummy-db-pass-1" not in out.out
        assert unwrap_events()[-1]["outcome"] == "no_matching_stanza"
    finally:
        toml.write_text(original)


def test_denied_session(env, tmp_path):
    ws = env["ws"]
    d = {"CLANKERKEYS_SESSION_DIR": str(tmp_path / "sessions")}
    out = ws.ck("request", "--identity", "e2e-alpha.identity", "--reason",
                "e2e: this one gets denied", "--no-wait", env=d)
    url, code = h.parse_request_output(out.out)
    env["approver"].decide(url, code, "deny", shot="denied")
    waited = ws.ck("wait", "--identity", "e2e-alpha.identity", "--timeout", "5s", env=d)
    assert waited.code == 2 and "denied" in waited.err, waited
    out = ws.fnox("get", "DB_PASSWORD", env=d)
    assert out.code != 0 and "session_denied" in out.err, out


def test_revoked_session(env, tmp_path):
    ws = env["ws"]
    d = {"CLANKERKEYS_SESSION_DIR": str(tmp_path / "sessions")}
    out = ws.ck("request", "--identity", "e2e-alpha.identity", "--reason",
                "e2e: this one gets revoked", "--no-wait", env=d)
    url, code = h.parse_request_output(out.out)
    env["approver"].decide(url, code, "approve")
    assert ws.fnox("get", "DB_PASSWORD", env=d).code == 0
    session_id = url.rstrip("/").split("/")[-1]
    h.manage("revoke_session", session_id)
    out = ws.fnox("get", "DB_PASSWORD", env=d)
    assert out.code != 0 and "session_revoked" in out.err, out


def test_stale_session_is_refused_and_deleted(env, tmp_path):
    ws = env["ws"]
    d = {"CLANKERKEYS_SESSION_DIR": str(tmp_path / "sessions")}
    out = ws.ck("request", "--identity", "e2e-alpha.identity", "--reason",
                "e2e: this one goes stale", "--no-wait", env=d)
    url, code = h.parse_request_output(out.out)
    env["approver"].decide(url, code, "approve")
    session_id = url.rstrip("/").split("/")[-1]
    h.django_shell(
        "from django.utils import timezone\n"
        "from keyrings.models import Session\n"
        f"Session.objects.filter(id={session_id!r}).update("
        "last_used_at=timezone.now() - timezone.timedelta(days=91))"
    )
    out = ws.fnox("get", "DB_PASSWORD", env=d)
    assert out.code != 0 and "session_expired" in out.err, out
    left = h.django_shell(
        "from keyrings.models import Session\n"
        f"print(Session.objects.filter(id={session_id!r}).count())")
    assert left.strip() == "0"


def test_file_keys_and_values_never_reach_logs_or_database(env):
    ws = env["ws"]
    personal = next(line for line in env["personal_key"].read_text().splitlines()
                    if line.startswith("AGE-SECRET-KEY-1"))
    file_key = h.file_key_from_personal(ws.secret_value("DB_PASSWORD"), personal)
    assert len(file_key) == 16
    haystacks = {"server logs": h.server_logs(), "database": h.database_dump()}
    needles = [file_key.hex(), base64.b64encode(file_key).decode().rstrip("="),
               "dummy-db-pass-1", "dummy-api-key-2"]
    for where, text in haystacks.items():
        for needle in needles:
            assert needle not in text, f"found a secret in the {where}"


def test_audit_log_screenshot(env):
    env["approver"].screenshot(f"{h.URL}/admin/keyrings/auditevent/", "audit-log")
