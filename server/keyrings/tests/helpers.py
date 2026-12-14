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
