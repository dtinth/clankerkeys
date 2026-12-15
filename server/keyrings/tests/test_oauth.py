"""The OAuth server that lets Claude connect: discovery, registration, consent, tokens."""

import pytest
from django.contrib.auth.models import User
from django.test import Client as HttpClient
from django.test import override_settings
from django.utils import timezone

from keyrings.models import AuditEvent, Connector, OAuthClient, OAuthCode, OAuthToken

from .helpers import ClaudeConnector, pkce_pair

pytestmark = pytest.mark.django_db

MCP_URL = "https://keys.example.test/mcp"


def test_discovery_documents(client):
    for path in (
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ):
        prm = client.get(path).json()
        assert prm["resource"] == MCP_URL
        assert prm["authorization_servers"] == ["https://keys.example.test"]
    asm = client.get("/.well-known/oauth-authorization-server").json()
    assert asm["issuer"] == "https://keys.example.test"
    assert asm["registration_endpoint"] == "https://keys.example.test/oauth/register"
    assert asm["authorization_endpoint"] == "https://keys.example.test/oauth/authorize"
    assert asm["token_endpoint"] == "https://keys.example.test/oauth/token"
    assert asm["code_challenge_methods_supported"] == ["S256"]
    assert asm["token_endpoint_auth_methods_supported"] == ["none"]


def test_mcp_without_a_token_points_to_the_metadata(client):
    res = client.post("/mcp", "{}", content_type="application/json")
    assert res.status_code == 401
    assert res["WWW-Authenticate"].startswith(
        'Bearer resource_metadata="https://keys.example.test/.well-known/'
        'oauth-protected-resource/mcp"'
    )


def test_full_connect_flow(client, browser, approver):
    claude = ClaudeConnector(HttpClient())
    res = claude.register()
    assert res.status_code == 201, res.content
    assert res.json()["token_endpoint_auth_method"] == "none"
    assert "client_secret" not in res.json()

    # Signed out: the consent page sends you to sign in first, and back.
    res = HttpClient().get("/oauth/authorize", claude.authorize_params())
    assert res.status_code == 302 and res["Location"].startswith("/admin/login/?next=")

    page = browser.get("/oauth/authorize", claude.authorize_params())
    body = page.content.decode()
    assert "Claude" in body and "claude.ai" in body and "Allow" in body

    params = claude.consent(browser)
    assert params["state"] == "st-123"
    assert params["iss"] == "https://keys.example.test"
    assert params["code"].startswith("ckac_")
    res = claude.exchange(params["code"])
    assert res.status_code == 200, res.content
    tokens = res.json()
    assert tokens["token_type"] == "Bearer" and tokens["expires_in"] == 3600
    assert tokens["access_token"].startswith("ckat_")
    assert tokens["refresh_token"].startswith("ckrt_")
    assert res["Cache-Control"] == "no-store"

    connector = Connector.objects.get()
    assert connector.user == approver and connector.is_active
    events = list(AuditEvent.objects.values_list("kind", "actor"))
    assert events == [("connector_authorized", "approver")]

    res = claude.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}})
    assert res.status_code == 200
    assert res.json()["result"]["protocolVersion"] == "2025-06-18"


def test_only_allowed_redirect_uris_can_register(client):
    for uri in (
        "https://evil.example/callback",
        "https://claude.ai.evil.example/api/mcp/auth_callback",
        "http://localhost:3118/callback",
    ):
        res = ClaudeConnector(client, redirect_uri=uri).register()
        assert (res.status_code, res.json()["error"]) == (400, "invalid_redirect_uri"), uri
    assert not OAuthClient.objects.exists()


@override_settings(OAUTH_ALLOW_LOOPBACK=True)
def test_loopback_redirects_when_turned_on(client, browser):
    claude = ClaudeConnector(client, redirect_uri="http://localhost/callback")
    assert claude.register().status_code == 201
    # Any port matches a loopback registration (RFC 8252).
    claude.redirect_uri = "http://localhost:3118/callback"
    page = browser.get("/oauth/authorize", claude.authorize_params())
    assert "program on the computer you" in page.content.decode()
    params = claude.consent(browser)
    assert claude.exchange(params["code"]).status_code == 200


def test_unknown_client_or_redirect_is_shown_not_redirected(client, browser):
    claude = ClaudeConnector(client)
    claude.register()
    res = browser.get("/oauth/authorize", claude.authorize_params(client_id="ckoc_nope"))
    assert res.status_code == 400 and "Location" not in res
    res = browser.get(
        "/oauth/authorize", claude.authorize_params(redirect_uri="https://evil.example/cb")
    )
    assert res.status_code == 400 and "Location" not in res
    assert "send you to a page it can" in res.content.decode()


@pytest.mark.parametrize(
    "overrides, error",
    [
        ({"code_challenge": ""}, "invalid_request"),
        ({"code_challenge_method": "plain"}, "invalid_request"),
        ({"response_type": "token"}, "unsupported_response_type"),
        ({"resource": "https://other.example/mcp"}, "invalid_target"),
    ],
)
def test_bad_authorization_requests_go_back_with_an_error(browser, overrides, error):
    from urllib.parse import parse_qs, urlsplit

    claude = ClaudeConnector(HttpClient())
    claude.register()
    res = browser.get("/oauth/authorize", claude.authorize_params(**overrides))
    assert res.status_code == 302
    query = parse_qs(urlsplit(res["Location"]).query)
    assert query["error"] == [error] and query["state"] == ["st-123"]


def test_deny_on_the_consent_page(browser):
    claude = ClaudeConnector(HttpClient())
    claude.register()
    params = claude.consent(browser, action="deny")
    assert params["error"] == "access_denied" and "code" not in params
    assert not Connector.objects.exists()
    assert AuditEvent.objects.get().kind == "connector_refused"


def test_consent_needs_the_approve_permission(client):
    claude = ClaudeConnector(HttpClient())
    claude.register()
    client.force_login(User.objects.create_user("nobody"))
    assert client.get("/oauth/authorize", claude.authorize_params()).status_code == 403
    res = client.post("/oauth/authorize", {**claude.authorize_params(), "action": "allow"})
    assert res.status_code == 403
    assert not OAuthCode.objects.exists()


def test_consent_post_needs_csrf(browser):
    claude = ClaudeConnector(HttpClient())
    claude.register()
    res = browser.post("/oauth/authorize", {**claude.authorize_params(), "action": "allow"})
    assert res.status_code == 403
    assert not OAuthCode.objects.exists()


def test_wrong_verifier_burns_the_code(browser):
    claude = ClaudeConnector(HttpClient())
    claude.register()
    code = claude.consent(browser)["code"]
    wrong, _ = pkce_pair()
    res = claude.exchange(code, verifier=wrong)
    assert (res.status_code, res.json()["error"]) == (400, "invalid_grant")
    res = claude.exchange(code)
    assert (res.status_code, res.json()["error"]) == (400, "invalid_grant")
    assert not Connector.objects.exists()


def test_code_works_once_and_expires(browser):
    claude = ClaudeConnector(HttpClient())
    claude.register()
    code = claude.consent(browser)["code"]
    assert claude.exchange(code).status_code == 200
    assert claude.exchange(code).json()["error"] == "invalid_grant"

    code = claude.consent(browser)["code"]
    OAuthCode.objects.update(expires_at=timezone.now() - timezone.timedelta(seconds=1))
    assert claude.exchange(code).json()["error"] == "invalid_grant"


def test_code_of_another_client_or_redirect_is_refused(browser):
    claude = ClaudeConnector(HttpClient())
    claude.register()
    other = ClaudeConnector(HttpClient())
    other.register()
    code = claude.consent(browser)["code"]
    other.verifier = claude.verifier
    assert other.exchange(code).json()["error"] == "invalid_grant"
    code = claude.consent(browser)["code"]
    res = claude.exchange(code, redirect_uri="https://claude.ai/elsewhere")
    assert res.json()["error"] == "invalid_grant"


def test_unknown_client_at_the_token_endpoint(client):
    res = client.post("/oauth/token", {"grant_type": "refresh_token", "client_id": "x"})
    assert (res.status_code, res.json()["error"]) == (401, "invalid_client")


def test_refresh_tokens_rotate(claude):
    old_access, old_refresh = claude.access_token, claude.refresh_token
    res = claude.refresh()
    assert res.status_code == 200, res.content
    assert claude.refresh_token != old_refresh
    assert claude.rpc("ping").status_code == 200
    assert claude.rpc("ping", token=old_access).status_code == 200  # until it expires
    res = claude.refresh(old_refresh)
    assert (res.status_code, res.json()["error"]) == (400, "invalid_grant")


def test_refresh_token_of_another_client_is_refused(claude):
    other = ClaudeConnector(HttpClient())
    other.register()
    res = other.refresh(claude.refresh_token)
    assert res.json()["error"] == "invalid_grant"


def test_expired_access_token(claude):
    OAuthToken.objects.filter(kind="access").update(
        expires_at=timezone.now() - timezone.timedelta(seconds=1)
    )
    res = claude.rpc("ping")
    assert res.status_code == 401
    assert 'error="invalid_token"' in res["WWW-Authenticate"]
    assert claude.refresh().status_code == 200
    assert claude.rpc("ping").status_code == 200


def test_turned_off_connector_loses_its_tokens(claude):
    from keyrings.admin import ConnectorAdmin

    class FakeRequest:
        user = User.objects.get(username="approver")
        META = {}

        def __init__(self):
            from django.contrib.messages.storage.fallback import FallbackStorage

            self.session = {}
            self._messages = FallbackStorage(self)

    admin = ConnectorAdmin(Connector, None)
    admin.deactivate(FakeRequest(), Connector.objects.all())
    assert claude.rpc("ping").status_code == 401
    assert claude.refresh().json()["error"] == "invalid_grant"
    assert AuditEvent.objects.filter(kind="connector_deactivated").count() == 1


def test_unused_registrations_and_expired_tokens_are_purged(claude):
    from keyrings.api import purge_stale_sessions

    unused = ClaudeConnector(HttpClient())
    unused.register()
    OAuthClient.objects.filter(client_id=unused.client_id).update(
        created_at=timezone.now() - timezone.timedelta(days=2)
    )
    OAuthClient.objects.filter(client_id=claude.client_id).update(
        created_at=timezone.now() - timezone.timedelta(days=2)
    )
    OAuthToken.objects.filter(kind="access").update(
        expires_at=timezone.now() - timezone.timedelta(seconds=1)
    )
    purge_stale_sessions(force=True)
    assert list(OAuthClient.objects.values_list("client_id", flat=True)) == [claude.client_id]
    assert list(OAuthToken.objects.values_list("kind", flat=True)) == ["refresh"]
