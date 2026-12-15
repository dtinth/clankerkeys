"""Test helpers: an age X25519 wrapper and a signing client, written from the age spec."""

import base64
import json
import os
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from keyrings import agecrypto, signing


def b64nopad(raw: bytes) -> str:
    return base64.b64encode(raw).decode().rstrip("=")


def wrap_x25519(recipient: str, file_key: bytes) -> dict:
    """An age X25519 stanza wrapping file_key to recipient, as JSON for the unwrap API."""
    their = agecrypto.public_bytes_from_recipient(recipient)
    eph = X25519PrivateKey.generate()
    share = eph.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    shared = eph.exchange(X25519PublicKey.from_public_bytes(their))
    wrap_key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=share + their, info=agecrypto.X25519_INFO
    ).derive(shared)
    body = ChaCha20Poly1305(wrap_key).encrypt(bytes(12), file_key, None)
    return {"type": "X25519", "args": [b64nopad(share)], "body": b64nopad(body)}


class AgentSession:
    """Plays the CLI: holds a session key and signs requests like the Go client does."""

    def __init__(self, client, credential: str | None):
        self.http = client
        self.credential = credential
        self.key = Ed25519PrivateKey.generate()
        self.token: str | None = None
        self.data: dict = {}

    @property
    def public_key_b64(self) -> str:
        raw = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return base64.b64encode(raw).decode()

    def headers(
        self, method: str, path: str, body: bytes, *, token=True, timestamp=None, key=None
    ) -> dict:
        ts = str(int(time.time()) if timestamp is None else timestamp)
        message = signing.canonical_string(method, path, ts, body)
        sig = base64.b64encode((key or self.key).sign(message)).decode()
        h = {"HTTP_CLANKERKEYS_TIMESTAMP": ts, "HTTP_CLANKERKEYS_SIGNATURE": sig}
        if self.credential is not None:
            h["HTTP_AUTHORIZATION"] = f"Bearer {self.credential}"
        if token and self.token:
            h["HTTP_CLANKERKEYS_SESSION"] = self.token
        return h

    def request_access(self, keyring: str, reason="testing", **overrides):
        payload = {
            "keyring": keyring,
            "public_key": self.public_key_b64,
            "reason": reason,
            "label": "test-host",
            **overrides,
        }
        body = json.dumps(payload).encode()
        res = self.http.post(
            "/v1/sessions",
            body,
            content_type="application/json",
            **self.headers("POST", "/v1/sessions", body, token=False),
        )
        if res.status_code == 201:
            self.data = res.json()
            self.token = self.data["token"]
        return res

    def current(self, **kw):
        return self.http.get(
            "/v1/sessions/current", **self.headers("GET", "/v1/sessions/current", b"", **kw)
        )

    def unwrap(self, keyring: str, stanzas: list, **kw):
        path = f"/v1/keyrings/{keyring}/unwrap"
        body = json.dumps({"stanzas": stanzas}).encode()
        return self.http.post(
            path, body, content_type="application/json", **self.headers("POST", path, body, **kw)
        )


def random_file_key() -> bytes:
    return os.urandom(16)


def pickup(agent: AgentSession, pickup_code: str, label="agent-host"):
    """Play `clankerkeys pickup`: bind the agent's key to a connector's request."""
    body = json.dumps(
        {"pickup_code": pickup_code, "public_key": agent.public_key_b64, "label": label}
    ).encode()
    res = agent.http.post(
        "/v1/pickup",
        body,
        content_type="application/json",
        **agent.headers("POST", "/v1/pickup", body, token=False),
    )
    if res.status_code == 201:
        agent.data = res.json()
        agent.token = agent.data["token"]
    return res


def pkce_pair() -> tuple[str, str]:
    import hashlib

    verifier = base64.urlsafe_b64encode(os.urandom(48)).decode().rstrip("=")
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
    return verifier, challenge.decode().rstrip("=")


CLAUDE_CALLBACK = "https://claude.ai/api/mcp/auth_callback"


class ClaudeConnector:
    """Plays Claude connecting to the server: registration, consent, tokens, MCP calls."""

    def __init__(self, http, redirect_uri=CLAUDE_CALLBACK):
        self.http = http
        self.redirect_uri = redirect_uri
        self.client_id = ""
        self.access_token = ""
        self.refresh_token = ""
        self.verifier, self.challenge = pkce_pair()
        self.next_id = 0

    def register(self, **overrides):
        payload = {"client_name": "Claude", "redirect_uris": [self.redirect_uri], **overrides}
        res = self.http.post(
            "/oauth/register", json.dumps(payload), content_type="application/json"
        )
        if res.status_code == 201:
            self.client_id = res.json()["client_id"]
        return res

    def authorize_params(self, **overrides) -> dict:
        return {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "code_challenge": self.challenge,
            "code_challenge_method": "S256",
            "state": "st-123",
            "scope": "keyrings:request",
            "resource": "https://keys.example.test/mcp",
            **overrides,
        }

    def consent(self, browser, action="allow", **overrides):
        """Open the consent page in a signed-in browser and press a button. Returns the
        redirect's query parameters."""
        from urllib.parse import parse_qs, urlsplit

        params = self.authorize_params(**overrides)
        page = browser.get("/oauth/authorize", params)
        assert page.status_code == 200, page.content
        token = page.cookies["csrftoken"].value
        res = browser.post(
            "/oauth/authorize", {**params, "action": action, "csrfmiddlewaretoken": token}
        )
        assert res.status_code == 302, res.content
        location = res["Location"]
        assert location.startswith(self.redirect_uri + "?"), location
        return {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}

    def exchange(self, code: str, verifier=None, **overrides):
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.redirect_uri,
            "client_id": self.client_id,
            "code_verifier": verifier or self.verifier,
            "resource": "https://keys.example.test/mcp",
            **overrides,
        }
        res = self.http.post("/oauth/token", data)
        if res.status_code == 200:
            self.access_token = res.json()["access_token"]
            self.refresh_token = res.json()["refresh_token"]
        return res

    def refresh(self, refresh_token=None):
        res = self.http.post(
            "/oauth/token",
            {
                "grant_type": "refresh_token",
                "refresh_token": refresh_token or self.refresh_token,
                "client_id": self.client_id,
            },
        )
        if res.status_code == 200:
            self.access_token = res.json()["access_token"]
            self.refresh_token = res.json()["refresh_token"]
        return res

    def connect(self, browser):
        assert self.register().status_code == 201
        params = self.consent(browser)
        assert self.exchange(params["code"]).status_code == 200
        return self

    def rpc(self, method: str, params=None, *, notification=False, token=None, **extra):
        message = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        if not notification:
            self.next_id += 1
            message["id"] = self.next_id
        headers = {"HTTP_ACCEPT": "application/json, text/event-stream", **extra}
        bearer = self.access_token if token is None else token
        if bearer:
            headers["HTTP_AUTHORIZATION"] = f"Bearer {bearer}"
        return self.http.post(
            "/mcp", json.dumps(message), content_type="application/json", **headers
        )

    def tool(self, name: str, arguments: dict):
        res = self.rpc("tools/call", {"name": name, "arguments": arguments})
        assert res.status_code == 200, res.content
        return res.json()["result"]
