"""Loading the master key and deriving keys from it."""

import base64
import binascii
import os
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .secrettypes import MasterKey

ENV_NAME = "CLANKERKEYS_MASTER_KEY"


class MasterKeyError(ValueError):
    pass


def parse_master_key(text: str) -> MasterKey:
    try:
        raw = base64.b64decode(text.strip(), validate=True)
    except (binascii.Error, ValueError) as e:
        raise MasterKeyError(f"{ENV_NAME} must be base64") from e
    if len(raw) != 32:
        raise MasterKeyError(f"{ENV_NAME} must decode to exactly 32 bytes")
    return MasterKey(raw)


def load_master_key_from_env() -> MasterKey | None:
    """The master key, or None when the variable is unset (a system check then fails)."""
    text = os.environ.get(ENV_NAME, "")
    if not text:
        return None
    return parse_master_key(text)


def derive_key(master_key: MasterKey, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=b"clankerkeys", info=info).derive(
        master_key.expose_for_key_derivation()
    )


def derive_django_secret_key(master_key: MasterKey | None) -> str:
    if master_key is None:
        # Only reachable for commands that need no master key (generate_master_key).
        # The system check in checks.py stops everything else.
        return secrets.token_urlsafe(50)
    return base64.urlsafe_b64encode(derive_key(master_key, b"django SECRET_KEY v1", 48)).decode()


def generate_master_key_text() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")
