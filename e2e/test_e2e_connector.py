"""End to end through the MCP connector: Claude connects with OAuth, asks for access with
the request_access tool, and the CLI claims the request with only the pickup link.

Nothing here sets CLANKERKEYS_CLIENT_CREDENTIAL: the pickup link is the credential.
"""

import base64
import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

import pytest

import harness as h

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")

CALLBACK = "https://claude.ai/api/mcp/auth_callback"
DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def post(path, data=None, *, json_body=None, headers=None):
    """POST to the server; returns (status, headers, parsed JSON or text)."""
    if json_body is not None:
        body = json.dumps(json_body).encode()
        headers = {"Content-Type": "application/json", **(headers or {})}
    else:
        body = urllib.parse.urlencode(data or {}).encode()
    req = urllib.request.Request(h.URL + path, data=body, headers=headers or {}, method="POST")
    try:
        with DIRECT.open(req) as res:
            status, hdrs, raw = res.status, res.headers, res.read()
    except urllib.error.HTTPError as e:
        status, hdrs, raw = e.code, e.headers, e.read()
    try:
        return status, hdrs, json.loads(raw)
    except ValueError:
        return status, hdrs, raw.decode()


def connect_claude(approver: h.HttpApprover) -> str:
    """Register, consent on the real page as the signed-in admin, and get an access token."""
    status, _, reg = post("/oauth/register",
                          json_body={"client_name": "Claude", "redirect_uris": [CALLBACK]})
    assert status == 201, reg
    verifier = base64.urlsafe_b64encode(os.urandom(48)).decode().rstrip("=")
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    params = {
        "response_type": "code", "client_id": reg["client_id"], "redirect_uri": CALLBACK,
        "code_challenge": challenge, "code_challenge_method": "S256", "state": "e2e",
        "scope": "keyrings:request", "resource": f"{h.URL}/mcp",
    }
    consent_url = f"{h.URL}/oauth/authorize?{urllib.parse.urlencode(params)}"
    page = approver.opener.open(consent_url).read().decode()
    assert 'data-testid="client-name"' in page and "Claude" in page
    no_redirect = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(approver.jar),
        NoRedirect())
    form = urllib.parse.urlencode(
        {**params, "action": "allow", "csrfmiddlewaretoken": approver._csrf()}).encode()
    req = urllib.request.Request(f"{h.URL}/oauth/authorize", data=form,
                                 headers={"Referer": consent_url})
    with pytest.raises(urllib.error.HTTPError) as redirect:
        no_redirect.open(req)
    assert redirect.value.code == 302
    location = redirect.value.headers["Location"]
    assert location.startswith(CALLBACK + "?"), location
    query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(location).query))
    assert query["state"] == "e2e"
    status, _, tokens = post("/oauth/token", {
        "grant_type": "authorization_code", "code": query["code"], "redirect_uri": CALLBACK,
        "client_id": reg["client_id"], "code_verifier": verifier, "resource": f"{h.URL}/mcp",
    })
    assert status == 200, tokens
    return tokens["access_token"]


def mcp(token, method, params=None, msg_id=1):
    status, _, out = post("/mcp", json_body={"jsonrpc": "2.0", "id": msg_id, "method": method,
                                            "params": params or {}},
                          headers={"Authorization": f"Bearer {token}",
                                   "Accept": "application/json, text/event-stream"})
    assert status == 200, out
    return out["result"]


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    h.create_admin()
    recipient = h.manage("create_keyring", "e2e-connector").strip()
    root = tmp_path_factory.mktemp("connector")
    ws = h.Workspace(root, "")
    ws.env.pop("CLANKERKEYS_CLIENT_CREDENTIAL")
    out = ws.ck("identity", "--url", h.URL, "--keyring", "e2e-connector")
    assert out.code == 0, out
    (ws.project / "keyring.identity").write_text(out.out)
    (ws.project / "fnox.toml").write_text(f"""
[providers.keyring]
type = "age"
recipients = ["{recipient}"]
key_file = "keyring.identity"
""")
    http_approver = h.HttpApprover()
    shots = h.make_approver()
    yield {"ws": ws, "approver": http_approver, "shots": shots, "state": {}}
    shots.close()


def test_claude_connects_with_oauth(env):
    if h.USE_BROWSER:
        # Evidence: the consent page, as Thai sees it (opened, not submitted).
        status, _, reg = post("/oauth/register",
                              json_body={"client_name": "Claude", "redirect_uris": [CALLBACK]})
        assert status == 201
        params = {"response_type": "code", "client_id": reg["client_id"],
                  "redirect_uri": CALLBACK, "code_challenge": "x" * 43,
                  "code_challenge_method": "S256", "state": "s", "scope": "keyrings:request",
                  "resource": f"{h.URL}/mcp"}
        env["shots"].screenshot(f"{h.URL}/oauth/authorize?{urllib.parse.urlencode(params)}",
                                "connector-consent")
    token = connect_claude(env["approver"])
    env["state"]["token"] = token
    names = [t["name"] for t in mcp(token, "tools/list")["tools"]]
    assert names == ["list_keyrings", "request_access"]


def test_set_encrypts_without_the_server(env):
    out = env["ws"].fnox("set", "DEPLOY_TOKEN", "dummy-deploy-token-3", "--provider", "keyring")
    assert out.code == 0, out


def test_request_access_returns_two_links(env):
    result = mcp(env["state"]["token"], "tools/call",
                 {"name": "request_access",
                  "arguments": {"keyring": "e2e-connector", "reason": "e2e: deploy the site"}})
    out = result["structuredContent"]
    assert out["approve_url"].startswith(f"{h.URL}/approve/")
    assert re.fullmatch(re.escape(h.URL) + r"/pickup#ckp_[\w-]+", out["pickup_url"])
    assert "cks_" not in json.dumps(result)
    env["state"]["request"] = out
    # Before pickup the approval page only waits; it has nothing to approve.
    page = env["approver"].opener.open(out["approve_url"]).read().decode()
    assert 'data-testid="awaiting-pickup"' in page
    env["shots"].screenshot(out["approve_url"], "connector-awaiting-pickup")


def test_pickup_without_a_client_credential(env):
    ws, req = env["ws"], env["state"]["request"]
    out = ws.ck("pickup", req["pickup_url"], "--identity", "keyring.identity", "--no-wait")
    assert out.code == 0, out
    url, code = h.parse_request_output(out.out)
    assert url == req["approve_url"]
    env["state"]["code"] = code
    out = ws.fnox("get", "DEPLOY_TOKEN")
    assert out.code != 0 and "waiting for approval" in out.err, out


def test_pickup_link_works_once(env):
    out = env["ws"].ck("pickup", env["state"]["request"]["pickup_url"], "--no-wait")
    assert out.code == 2 and "pickup_used" in out.err, out


def test_approve_and_decrypt(env):
    ws, req = env["ws"], env["state"]["request"]
    env["shots"].decide(req["approve_url"], env["state"]["code"], "approve",
                        shot="connector-approval")
    out = ws.ck("wait", "--identity", "keyring.identity", "--timeout", "10s")
    assert out.code == 0 and "Approved" in out.out, out
    out = ws.fnox("get", "DEPLOY_TOKEN")
    assert (out.code, out.out.strip()) == (0, "dummy-deploy-token-3"), out


def test_turning_off_the_connector_stops_its_sessions(env):
    h.django_shell("from keyrings.models import Connector\n"
                   "Connector.objects.update(is_active=False)")
    out = env["ws"].fnox("get", "DEPLOY_TOKEN")
    assert out.code != 0 and "connector_inactive" in out.err, out


def test_pickup_code_and_tokens_never_reach_logs_or_database(env):
    code = env["state"]["request"]["pickup_url"].split("#", 1)[1]
    session = json.loads(env["ws"].session_files()[0].read_text())
    token = session.get("token", "")
    assert token.startswith("cks_")
    haystacks = {"server logs": h.server_logs(), "database": h.database_dump()}
    for where, text in haystacks.items():
        for needle in (code, token, env["state"]["token"], "dummy-deploy-token-3"):
            assert needle not in text, f"found a secret in the {where}"


def test_session_file_is_private(env):
    for path in env["ws"].session_files():
        assert oct(path.stat().st_mode & 0o777) == "0o600"
