"""The OAuth 2.1 server that guards the MCP endpoint, so Claude can connect as a connector.

Claude registers itself (RFC 7591), sends the person here to allow it (authorization
code with PKCE S256), and then calls the MCP endpoint with a bearer token. The
discovery documents follow RFC 9728 (protected resource) and RFC 8414 (authorization
server).

What a connector can do is small on purpose: it can list keyrings and ask for access.
Each request still has to be approved on its own page, and a connector never sees a key.

Tokens can only be sent to redirect URIs on an allowlist (settings.OAUTH_REDIRECT_URIS),
so a registration from anywhere else is refused before anyone is asked to allow it.
"""

import base64
import hashlib
import hmac
import json
import logging
import re
from urllib.parse import urlencode, urlsplit

from django.conf import settings
from django.contrib.auth.views import redirect_to_login
from django.db import transaction
from django.http import HttpResponseRedirect, JsonResponse
from django.shortcuts import render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from .api import audit, remote_addr
from .models import (
    AuditEvent,
    Connector,
    OAuthClient,
    OAuthCode,
    OAuthToken,
    hash_secret,
)

logger = logging.getLogger(__name__)

SCOPE = "keyrings:request"
SUPPORTED_SCOPES = [SCOPE, "offline_access"]
LOOPBACK_HOSTS = {"localhost", "127.0.0.1"}
PKCE_VALUE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
MAX_REDIRECT_URIS = 5


def issuer() -> str:
    return settings.PUBLIC_URL


def mcp_url() -> str:
    return settings.PUBLIC_URL + "/mcp"


def resource_metadata_url() -> str:
    return settings.PUBLIC_URL + "/.well-known/oauth-protected-resource/mcp"


# --- Redirect URIs --------------------------------------------------------------------


def _is_loopback(uri: str) -> bool:
    try:
        u = urlsplit(uri)
        u.port  # noqa: B018 (raises on a bad port)
    except ValueError:
        return False
    return (
        u.scheme == "http"
        and u.hostname in LOOPBACK_HOSTS
        and u.path == "/callback"
        and not u.query
        and not u.fragment
        and "@" not in u.netloc
    )


def redirect_uri_allowed(uri: str) -> bool:
    """Only Claude's callback (and loopback, if turned on) may receive codes."""
    if uri in settings.OAUTH_REDIRECT_URIS:
        return True
    return settings.OAUTH_ALLOW_LOOPBACK and _is_loopback(uri)


def redirect_matches(registered: str, given: str) -> bool:
    """Exact match, except that a loopback URI may use any port (RFC 8252 section 7.3)."""
    if registered == given:
        return True
    if _is_loopback(registered) and _is_loopback(given):
        r, g = urlsplit(registered), urlsplit(given)
        return r.hostname == g.hostname
    return False


# --- Discovery ------------------------------------------------------------------------


def _json(data: dict, status: int = 200) -> JsonResponse:
    res = JsonResponse(data, status=status)
    res["Cache-Control"] = "no-store"
    return res


@require_GET
def protected_resource_metadata(request):
    return JsonResponse(
        {
            "resource": mcp_url(),
            "authorization_servers": [issuer()],
            "scopes_supported": [SCOPE],
            "bearer_methods_supported": ["header"],
            "resource_name": "clankerkeys",
        }
    )


@require_GET
def authorization_server_metadata(request):
    return JsonResponse(
        {
            "issuer": issuer(),
            "authorization_endpoint": settings.PUBLIC_URL + reverse("oauth_authorize"),
            "token_endpoint": settings.PUBLIC_URL + reverse("oauth_token"),
            "registration_endpoint": settings.PUBLIC_URL + reverse("oauth_register"),
            "scopes_supported": SUPPORTED_SCOPES,
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "authorization_response_iss_parameter_supported": True,
        }
    )


# --- Registration (RFC 7591) ----------------------------------------------------------


def _registration_error(code: str, description: str) -> JsonResponse:
    return _json({"error": code, "error_description": description}, status=400)


@csrf_exempt
@require_POST
def register(request):
    try:
        body = json.loads(request.body or b"{}")
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _registration_error("invalid_client_metadata", "body must be JSON")
    if not isinstance(body, dict):
        return _registration_error("invalid_client_metadata", "body must be a JSON object")
    uris = body.get("redirect_uris")
    if (
        not isinstance(uris, list)
        or not 0 < len(uris) <= MAX_REDIRECT_URIS
        or not all(isinstance(u, str) for u in uris)
    ):
        return _registration_error("invalid_redirect_uri", "redirect_uris must list 1-5 URIs")
    refused = [u for u in uris if not redirect_uri_allowed(u)]
    if refused:
        logger.info("refused an OAuth registration with redirect URIs %s", refused)
        return _registration_error(
            "invalid_redirect_uri", "this server only sends tokens to its allowed redirect URIs"
        )
    grant_types = body.get("grant_types", ["authorization_code", "refresh_token"])
    if not isinstance(grant_types, list) or not set(grant_types) <= {
        "authorization_code",
        "refresh_token",
    }:
        return _registration_error(
            "invalid_client_metadata", "only authorization_code and refresh_token are supported"
        )
    if body.get("response_types", ["code"]) != ["code"]:
        return _registration_error("invalid_client_metadata", "only response type code")
    name = body.get("client_name", "")
    if not isinstance(name, str):
        return _registration_error("invalid_client_metadata", "client_name must be a string")
    client = OAuthClient.objects.create(
        client_id=OAuthClient.new_client_id(),
        client_name=name.strip()[:200],
        redirect_uris=uris,
        remote_addr=remote_addr(request),
    )
    # Every client is public: no secret is issued, PKCE protects the code instead.
    return _json(
        {
            "client_id": client.client_id,
            "client_id_issued_at": int(client.created_at.timestamp()),
            "client_name": client.client_name,
            "redirect_uris": client.redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        },
        status=201,
    )


# --- Authorization --------------------------------------------------------------------


def _redirect_with(redirect_uri: str, params: dict) -> HttpResponseRedirect:
    sep = "&" if urlsplit(redirect_uri).query else "?"
    res = HttpResponseRedirect(redirect_uri + sep + urlencode(params))
    res["Cache-Control"] = "no-store"
    return res


def _error_page(request, message: str, status: int = 400):
    return render(request, "keyrings/oauth_error.html", {"message": message}, status=status)


@never_cache
@require_http_methods(["GET", "POST"])
def authorize(request):
    params = request.GET if request.method == "GET" else request.POST
    client = OAuthClient.objects.filter(client_id=params.get("client_id", "")).first()
    if client is None:
        return _error_page(request, "This connector isn't registered with this server.")
    redirect_uri = params.get("redirect_uri", "")
    if not redirect_uri and len(client.redirect_uris) == 1:
        redirect_uri = client.redirect_uris[0]
    if not (
        redirect_uri_allowed(redirect_uri)
        and any(redirect_matches(r, redirect_uri) for r in client.redirect_uris)
    ):
        # Never redirect to a URI we can't vouch for; show the error here instead.
        return _error_page(request, "The connector asked to send you to a page it can't use.")

    state = params.get("state", "")

    def fail(code: str, description: str):
        out = {"error": code, "error_description": description, "iss": issuer()}
        if state:
            out["state"] = state
        return _redirect_with(redirect_uri, out)

    if params.get("response_type") != "code":
        return fail("unsupported_response_type", "only response_type=code is supported")
    challenge = params.get("code_challenge", "")
    if params.get("code_challenge_method") != "S256" or not PKCE_VALUE.match(challenge):
        return fail("invalid_request", "PKCE with code_challenge_method=S256 is required")
    resource = params.get("resource", "")
    if resource and resource.rstrip("/") != mcp_url():
        return fail("invalid_target", f"this server only issues tokens for {mcp_url()}")

    if not request.user.is_authenticated:
        if request.method != "GET":
            return _error_page(request, "Sign in first.", status=403)
        return redirect_to_login(request.get_full_path(), login_url=reverse("admin:login"))
    if not request.user.has_perm("keyrings.approve_session"):
        return _error_page(request, "Your account can't approve access requests.", status=403)

    fields = {
        "client_id": client.client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": state,
        "resource": resource,
        "scope": params.get("scope", ""),
    }
    if request.method == "GET":
        return render(
            request,
            "keyrings/oauth_consent.html",
            {
                "client": client,
                "redirect_host": urlsplit(redirect_uri).netloc,
                "loopback": _is_loopback(redirect_uri),
                "fields": fields,
            },
        )

    if request.POST.get("action") != "allow":
        audit(
            AuditEvent.Kind.CONNECTOR_REFUSED,
            allowed=False,
            outcome="access_denied",
            request=request,
            actor=request.user.get_username(),
        )
        return fail("access_denied", "the person did not allow this connector")
    code_row = OAuthCode(
        oauth_client=client,
        user=request.user,
        redirect_uri=redirect_uri,
        code_challenge=challenge,
        scope=SCOPE,
        expires_at=timezone.now() + timezone.timedelta(seconds=settings.OAUTH_CODE_SECONDS),
    )
    code = code_row.issue_code()
    code_row.save()
    out = {"code": code, "iss": issuer()}
    if state:
        out["state"] = state
    return _redirect_with(redirect_uri, out)


# --- Tokens ---------------------------------------------------------------------------


def _token_error(code: str, description: str, status: int = 400) -> JsonResponse:
    return _json({"error": code, "error_description": description}, status=status)


def pkce_matches(verifier: str, challenge: str) -> bool:
    if not PKCE_VALUE.match(verifier):
        return False
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    expected = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return hmac.compare_digest(expected, challenge)


def _client_id_from(request) -> str:
    header = request.META.get("HTTP_AUTHORIZATION", "")
    if header.startswith("Basic "):
        try:
            decoded = base64.b64decode(header[6:]).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return ""
        return decoded.split(":", 1)[0]
    return request.POST.get("client_id", "")


def _issue_tokens(connector: Connector) -> JsonResponse:
    now = timezone.now()
    access = OAuthToken(
        connector=connector,
        kind=OAuthToken.Kind.ACCESS,
        expires_at=now + timezone.timedelta(seconds=settings.OAUTH_ACCESS_TOKEN_SECONDS),
    )
    access_token = access.issue_token()
    access.save()
    refresh = OAuthToken(
        connector=connector,
        kind=OAuthToken.Kind.REFRESH,
        expires_at=now + timezone.timedelta(days=settings.SESSION_IDLE_DAYS),
    )
    refresh_token = refresh.issue_token()
    refresh.save()
    connector.last_used_at = now
    connector.save(update_fields=["last_used_at"])
    return _json(
        {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": settings.OAUTH_ACCESS_TOKEN_SECONDS,
            "refresh_token": refresh_token,
            "scope": connector.scope,
        }
    )


@csrf_exempt
@require_POST
def token(request):
    client = OAuthClient.objects.filter(client_id=_client_id_from(request)).first()
    if client is None:
        return _token_error("invalid_client", "unknown client_id", status=401)
    grant_type = request.POST.get("grant_type")
    now = timezone.now()
    with transaction.atomic():
        if grant_type == "authorization_code":
            code = (
                OAuthCode.objects.select_related("user")
                .filter(code_hash=hash_secret(request.POST.get("code", "")))
                .first()
            )
            if code is None:
                return _token_error("invalid_grant", "unknown or used authorization code")
            code.delete()  # one use, whatever happens next
            if code.oauth_client_id != client.id or code.expires_at < now:
                return _token_error("invalid_grant", "authorization code expired or not yours")
            if request.POST.get("redirect_uri", code.redirect_uri) != code.redirect_uri:
                return _token_error("invalid_grant", "redirect_uri does not match")
            if not pkce_matches(request.POST.get("code_verifier", ""), code.code_challenge):
                return _token_error("invalid_grant", "code_verifier does not match")
            resource = request.POST.get("resource", "")
            if resource and resource.rstrip("/") != mcp_url():
                return _token_error("invalid_target", f"only {mcp_url()} is served here")
            connector = Connector.objects.create(
                oauth_client=client, user=code.user, scope=code.scope
            )
            audit(
                AuditEvent.Kind.CONNECTOR_AUTHORIZED,
                allowed=True,
                outcome="ok",
                request=request,
                connector=connector,
                actor=code.user.get_username(),
            )
            return _issue_tokens(connector)
        if grant_type == "refresh_token":
            old = (
                OAuthToken.objects.select_related("connector")
                .filter(
                    token_hash=hash_secret(request.POST.get("refresh_token", "")),
                    kind=OAuthToken.Kind.REFRESH,
                )
                .first()
            )
            if (
                old is None
                or old.connector.oauth_client_id != client.id
                or old.expires_at < now
                or not old.connector.is_active
            ):
                return _token_error("invalid_grant", "unknown, expired or revoked refresh token")
            old.delete()  # rotate: each refresh token works once
            return _issue_tokens(old.connector)
    return _token_error("unsupported_grant_type", "use authorization_code or refresh_token")


# --- Bearer tokens on the MCP endpoint ------------------------------------------------


class Unauthorized(Exception):
    def __init__(self, error: str = "", description: str = ""):
        super().__init__(description)
        self.error, self.description = error, description

    def response(self) -> JsonResponse:
        challenge = f'Bearer resource_metadata="{resource_metadata_url()}", scope="{SCOPE}"'
        if self.error:
            challenge += f', error="{self.error}", error_description="{self.description}"'
        res = _json(
            {"error": self.error or "unauthorized", "error_description": self.description},
            status=401,
        )
        res["WWW-Authenticate"] = challenge
        return res


def authenticate_bearer(request) -> Connector:
    header = request.META.get("HTTP_AUTHORIZATION", "")
    if not header.startswith("Bearer "):
        raise Unauthorized("", "sign in to use this server")
    row = (
        OAuthToken.objects.select_related("connector__oauth_client", "connector__user")
        .filter(token_hash=hash_secret(header[7:].strip()), kind=OAuthToken.Kind.ACCESS)
        .first()
    )
    if row is None or row.expires_at < timezone.now():
        raise Unauthorized("invalid_token", "the access token is unknown or expired")
    if not row.connector.is_active:
        raise Unauthorized("invalid_token", "this connector was turned off")
    return row.connector
