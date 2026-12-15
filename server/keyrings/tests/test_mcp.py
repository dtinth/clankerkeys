"""The MCP connector: Claude asks for access, the CLI picks the request up, a person approves."""

import base64
import json

import pytest
from django.utils import timezone

from keyrings.models import AuditEvent, Connector, Session

from .helpers import AgentSession, ClaudeConnector, pickup, random_file_key, wrap_x25519


@pytest.fixture
def cli(client):
    """The CLI in a session that has no client credential: the pickup link is all it has."""
    return AgentSession(client, None)


def ask(claude, keyring="alpha", reason="deploy the docs site"):
    result = claude.tool("request_access", {"keyring": keyring, "reason": reason})
    assert not result.get("isError"), result
    return result["structuredContent"]


def code_of(pickup_url: str) -> str:
    return pickup_url.split("#", 1)[1]


def test_initialize_lists_tools(claude):
    res = claude.rpc(
        "initialize",
        {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t"}},
    )
    assert res.status_code == 200
    result = res.json()["result"]
    assert result["protocolVersion"] == "2025-06-18"
    assert "tools" in result["capabilities"]
    names = [t["name"] for t in claude.rpc("tools/list").json()["result"]["tools"]]
    assert names == ["list_keyrings", "request_access"]


def test_unknown_protocol_version_gets_ours(claude):
    res = claude.rpc("initialize", {"protocolVersion": "1999-01-01", "capabilities": {}})
    assert res.json()["result"]["protocolVersion"] == "2025-11-25"


def test_list_keyrings(claude, keyring_alpha, keyring_beta):
    result = claude.tool("list_keyrings", {})
    names = [k["name"] for k in result["structuredContent"]["keyrings"]]
    assert names == ["alpha", "beta"]


def test_request_access_returns_two_links_and_no_secret(claude, keyring_alpha):
    result = claude.tool("request_access", {"keyring": "alpha", "reason": "deploy"})
    out = result["structuredContent"]
    session = Session.objects.get(id=out["session_id"])
    assert session.connector is not None and session.client is None
    assert session.status == Session.Status.PENDING
    assert out["approve_url"] == f"https://keys.example.test/approve/{session.id}/"
    assert out["pickup_url"].startswith("https://keys.example.test/pickup#ckp_")
    assert out["recipient"] == keyring_alpha.recipient
    assert "15 minutes" in result["content"][0]["text"]
    # The tool result never carries a session token or anything about the key.
    raw = json.dumps(result)
    assert "cks_" not in raw
    assert "AGE-SECRET-KEY" not in raw.upper()
    # The pickup code is stored only as a hash.
    assert code_of(out["pickup_url"]) not in json.dumps(list(Session.objects.values()), default=str)
    event = AuditEvent.objects.get(kind=AuditEvent.Kind.SESSION_REQUESTED)
    assert event.client_name.startswith("connector")


def test_unknown_keyring_is_a_tool_error(claude, keyring_alpha):
    result = claude.tool("request_access", {"keyring": "nope", "reason": "x"})
    assert result["isError"] is True
    assert "alpha" in result["content"][0]["text"]
    assert not Session.objects.exists()


def test_reason_is_required(claude, keyring_alpha):
    res = claude.rpc("tools/call", {"name": "request_access", "arguments": {"keyring": "alpha"}})
    assert res.json()["error"]["code"] == -32602


def test_full_flow_without_client_credential(claude, cli, keyring_alpha, approve):
    out = ask(claude)
    # Approving before pickup does nothing: there is no key to approve yet.
    page = approve(out["session_id"])
    assert b'data-testid="awaiting-pickup"' in page.content
    assert Session.objects.get(id=out["session_id"]).status == Session.Status.PENDING

    res = pickup(cli, code_of(out["pickup_url"]))
    assert res.status_code == 201, res.content
    assert res.json()["status"] == "pending"
    assert cli.token.startswith("cks_")
    session = Session.objects.get(id=out["session_id"])
    assert res.json()["verification_code"] == session.verification_code

    page = approve(out["session_id"])
    assert Session.objects.get(id=out["session_id"]).status == Session.Status.APPROVED
    assert cli.current().json()["status"] == "approved"

    file_key = random_file_key()
    stanza = wrap_x25519(keyring_alpha.recipient, file_key)
    res = cli.unwrap("alpha", [stanza])
    assert res.status_code == 200, res.content
    assert base64.b64decode(res.json()["file_key"]) == file_key


def test_any_authorization_header_is_ignored_for_connector_sessions(
    claude, client, keyring_alpha, approve
):
    out = ask(claude)
    cli = AgentSession(client, "something-a-proxy-added")
    assert pickup(cli, code_of(out["pickup_url"])).status_code == 201
    approve(out["session_id"])
    assert cli.current().json()["status"] == "approved"


def test_pickup_works_once(claude, cli, client, keyring_alpha):
    code = code_of(ask(claude)["pickup_url"])
    assert pickup(cli, code).status_code == 201
    other = AgentSession(client, None)
    res = pickup(other, code)
    assert res.status_code == 409
    assert res.json()["error"] == "pickup_used"
    assert AuditEvent.objects.filter(outcome="pickup_used").count() == 1


def test_pickup_expires_after_15_minutes(claude, cli, keyring_alpha):
    out = ask(claude)
    Session.objects.filter(id=out["session_id"]).update(
        created_at=timezone.now() - timezone.timedelta(minutes=16)
    )
    res = pickup(cli, code_of(out["pickup_url"]))
    assert res.status_code == 410
    assert res.json()["error"] == "pickup_expired"


def test_picked_up_request_waits_longer_than_15_minutes(claude, cli, keyring_alpha, approve):
    out = ask(claude)
    assert pickup(cli, code_of(out["pickup_url"])).status_code == 201
    Session.objects.filter(id=out["session_id"]).update(
        created_at=timezone.now() - timezone.timedelta(minutes=30)
    )
    approve(out["session_id"])
    assert cli.current().json()["status"] == "approved"


def test_unpicked_requests_are_purged_after_15_minutes(claude, keyring_alpha):
    from keyrings.api import purge_stale_sessions

    out = ask(claude)
    purge_stale_sessions(force=True)
    assert Session.objects.filter(id=out["session_id"]).exists()
    Session.objects.filter(id=out["session_id"]).update(
        created_at=timezone.now() - timezone.timedelta(minutes=16)
    )
    purge_stale_sessions(force=True)
    assert not Session.objects.filter(id=out["session_id"]).exists()


def test_unknown_pickup_code(db, cli):
    res = pickup(cli, "ckp_not-a-real-code")
    assert res.status_code == 404
    assert res.json()["error"] == "invalid_pickup_code"


def test_pickup_needs_a_signature_from_the_key(claude, cli, keyring_alpha):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    code = code_of(ask(claude)["pickup_url"])
    body = json.dumps(
        {"pickup_code": code, "public_key": cli.public_key_b64, "label": "x"}
    ).encode()
    res = cli.http.post(
        "/v1/pickup",
        body,
        content_type="application/json",
        **cli.headers("POST", "/v1/pickup", body, token=False, key=Ed25519PrivateKey.generate()),
    )
    assert res.status_code == 401
    # The code still works for the real CLI.
    assert pickup(cli, code).status_code == 201


def test_denied_before_pickup(claude, cli, keyring_alpha, approve):
    out = ask(claude)
    approve(out["session_id"], "deny")
    res = pickup(cli, code_of(out["pickup_url"]))
    assert res.status_code == 403
    assert res.json()["error"] == "session_denied"


def test_turning_off_the_connector_stops_its_sessions(claude, cli, keyring_alpha, approve):
    out = ask(claude)
    pickup(cli, code_of(out["pickup_url"]))
    approve(out["session_id"])
    Connector.objects.update(is_active=False)
    res = cli.current()
    assert res.status_code == 401
    assert res.json()["error"] == "connector_inactive"


def test_client_sessions_still_need_their_credential(agent, client, keyring_alpha, approve):
    assert agent.request_access("alpha").status_code == 201
    approve(agent.data["session_id"])
    assert agent.current().status_code == 200
    without = AgentSession(client, None)
    without.key, without.token = agent.key, agent.token
    assert without.current().status_code == 401


def test_mcp_needs_a_bearer_token(client, keyring_alpha):
    res = ClaudeConnector(client).rpc("tools/list", token="")
    assert res.status_code == 401
    assert "resource_metadata=" in res["WWW-Authenticate"]


def test_notifications_get_202(claude):
    res = claude.rpc("notifications/initialized", notification=True)
    assert res.status_code == 202
    assert res.content == b""


def test_unknown_method(claude):
    assert claude.rpc("resources/list").json()["error"]["code"] == -32601


def test_get_is_not_allowed(claude, client):
    res = client.get("/mcp", HTTP_AUTHORIZATION=f"Bearer {claude.access_token}")
    assert res.status_code == 405


def test_foreign_origin_is_refused(claude):
    res = claude.rpc("tools/list", HTTP_ORIGIN="https://evil.example")
    assert res.status_code == 403


def test_own_origin_is_fine(claude):
    res = claude.rpc("tools/list", HTTP_ORIGIN="https://keys.example.test")
    assert res.status_code == 200


def test_bad_json(claude, client):
    res = client.post(
        "/mcp",
        "{not json",
        content_type="application/json",
        HTTP_AUTHORIZATION=f"Bearer {claude.access_token}",
    )
    assert res.json()["error"]["code"] == -32700


def test_admin_can_turn_off_a_connector_from_the_list(claude, client):
    from django.contrib.auth.models import User

    admin = User.objects.create_superuser("root", password="pw-for-tests-only")
    client.force_login(admin)
    connector = Connector.objects.get()
    page = client.get("/admin/keyrings/connector/")
    assert page.status_code == 200
    assert b'value="deactivate"' in page.content
    res = client.post(
        "/admin/keyrings/connector/",
        {"action": "deactivate", "_selected_action": [str(connector.pk)]},
    )
    assert res.status_code == 302
    connector.refresh_from_db()
    assert connector.is_active is False
    assert claude.rpc("ping").status_code == 401
