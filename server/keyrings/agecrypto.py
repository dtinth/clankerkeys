"""age X25519 primitives: making keyring keys, sealing them at rest, unwrapping stanzas.

Follows the age v1 spec (https://age-encryption.org/v1), X25519 recipient type only.
"""

import base64
import binascii
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import bech32
from .masterkey import derive_key
from .secrettypes import FileKey, KeyringScalar, MasterKey

X25519_INFO = b"age-encryption.org/v1/X25519"
SEAL_PREFIX = "v1."
SEAL_INFO = b"clankerkeys keyring identity seal v1"


class StanzaError(ValueError):
    """A stanza that is not well formed."""


@dataclass(frozen=True)
class Stanza:
    type: str
    args: tuple[str, ...]
    body: bytes

    @classmethod
    def from_json(cls, obj) -> "Stanza":
        if not isinstance(obj, dict):
            raise StanzaError("stanza must be an object")
        typ, args, body = obj.get("type"), obj.get("args", []), obj.get("body", "")
        if not isinstance(typ, str) or not typ:
            raise StanzaError("stanza type must be a non-empty string")
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            raise StanzaError("stanza args must be a list of strings")
        if not isinstance(body, str):
            raise StanzaError("stanza body must be a base64 string")
        return cls(typ, tuple(args), b64decode_nopad(body))


def b64decode_nopad(text: str) -> bytes:
    """Strict unpadded base64, as age uses in stanzas."""
    if "=" in text:
        raise StanzaError("base64 must not be padded")
    try:
        raw = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except (binascii.Error, ValueError) as e:
        raise StanzaError("invalid base64") from e
    if base64.b64encode(raw).decode().rstrip("=") != text:
        raise StanzaError("non-canonical base64")
    return raw


def recipient_from_public_bytes(public: bytes) -> str:
    return bech32.encode("age", public)


def public_bytes_from_recipient(recipient: str) -> bytes:
    hrp, data = bech32.decode(recipient)
    if hrp != "age" or len(data) != 32:
        raise ValueError("not an age X25519 recipient")
    return data


def _public_bytes(public: X25519PublicKey) -> bytes:
    return public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def generate_identity() -> tuple[str, KeyringScalar]:
    """A fresh X25519 identity: (age1... recipient, private scalar)."""
    private = X25519PrivateKey.generate()
    scalar = private.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    return recipient_from_public_bytes(_public_bytes(private.public_key())), KeyringScalar(scalar)


def parse_age_secret_key(text: str) -> KeyringScalar:
    hrp, data = bech32.decode(text.strip())
    if hrp != "age-secret-key-" or len(data) != 32:
        raise ValueError("not an AGE-SECRET-KEY-1... identity")
    return KeyringScalar(data)


def recipient_for_scalar(scalar: KeyringScalar) -> str:
    private = X25519PrivateKey.from_private_bytes(scalar.expose_for_crypto())
    return recipient_from_public_bytes(_public_bytes(private.public_key()))


def _seal_aad(recipient: str) -> bytes:
    return SEAL_INFO + b"\n" + recipient.encode("ascii")


def seal_scalar(master_key: MasterKey, recipient: str, scalar: KeyringScalar) -> str:
    """Encrypt a keyring's private scalar with the master key, bound to its recipient."""
    nonce = os.urandom(12)
    sealed = ChaCha20Poly1305(derive_key(master_key, SEAL_INFO)).encrypt(
        nonce, scalar.expose_for_crypto(), _seal_aad(recipient)
    )
    return SEAL_PREFIX + base64.b64encode(nonce + sealed).decode("ascii")


def open_scalar(master_key: MasterKey, recipient: str, sealed: str) -> KeyringScalar:
    if not sealed.startswith(SEAL_PREFIX):
        raise ValueError("unknown sealed key format")
    raw = base64.b64decode(sealed[len(SEAL_PREFIX) :], validate=True)
    try:
        scalar = ChaCha20Poly1305(derive_key(master_key, SEAL_INFO)).decrypt(
            raw[:12], raw[12:], _seal_aad(recipient)
        )
    except InvalidTag as e:
        raise ValueError(
            "cannot open the keyring's private key: wrong master key or tampered row"
        ) from e
    return KeyringScalar(scalar)


def unwrap_x25519(scalar: KeyringScalar, recipient: str, stanzas: list[Stanza]) -> FileKey | None:
    """The file key from the first X25519 stanza addressed to this keyring, or None."""
    private = X25519PrivateKey.from_private_bytes(scalar.expose_for_crypto())
    ours = public_bytes_from_recipient(recipient)
    for st in stanzas:
        if st.type != "X25519":
            continue
        if len(st.args) != 1:
            raise StanzaError("X25519 stanza must have exactly one argument")
        share = b64decode_nopad(st.args[0])
        if len(share) != 32:
            raise StanzaError("X25519 share must be 32 bytes")
        if len(st.body) != 32:
            raise StanzaError("X25519 stanza body must be 32 bytes")
        try:
            shared = private.exchange(X25519PublicKey.from_public_bytes(share))
        except ValueError:
            continue  # low-order point: all-zero shared secret
        if shared == bytes(32):
            continue
        wrap_key = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=share + ours, info=X25519_INFO
        ).derive(shared)
        try:
            raw = ChaCha20Poly1305(wrap_key).decrypt(bytes(12), st.body, None)
        except InvalidTag:
            continue  # this stanza is for another recipient
        return FileKey(raw)
    return None
