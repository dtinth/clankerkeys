"""Request signing with a session's Ed25519 key.

Every request a session makes carries:

  Clankerkeys-Timestamp: <unix seconds>
  Clankerkeys-Signature: <base64 Ed25519 signature of the canonical string>

The canonical string is these lines joined by "\\n":

  clankerkeys-request-v1
  <HTTP method, upper case>
  <request path, no query string>
  <timestamp>
  <lowercase hex SHA-256 of the request body>

The Go client implements the same thing in internal/protocol; both are tested against
testdata/signing-vector.json.
"""

import base64
import binascii
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SIGNATURE_DOMAIN = "clankerkeys-request-v1"
VERIFICATION_DOMAIN = b"clankerkeys verification code v1\n"


def canonical_string(method: str, path: str, timestamp: str, body: bytes) -> bytes:
    return "\n".join(
        [SIGNATURE_DOMAIN, method.upper(), path, timestamp, hashlib.sha256(body).hexdigest()]
    ).encode("utf-8")


def parse_public_key(text: str) -> bytes:
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as e:
        raise ValueError("public_key must be base64") from e
    if len(raw) != 32:
        raise ValueError("public_key must be a 32-byte Ed25519 public key")
    Ed25519PublicKey.from_public_bytes(raw)
    return raw


def verify(public_key: bytes, signature_b64: str, message: bytes) -> bool:
    try:
        sig = base64.b64decode(signature_b64, validate=True)
        Ed25519PublicKey.from_public_bytes(public_key).verify(sig, message)
    except (binascii.Error, ValueError, InvalidSignature):
        return False
    return True


def verification_code(public_key: bytes) -> str:
    """A short code shown by the CLI and on the approval page, to match the two."""
    digest = hashlib.sha256(VERIFICATION_DOMAIN + public_key).digest()
    code = base64.b32encode(digest).decode("ascii")[:8]
    return f"{code[:4]}-{code[4:]}"
