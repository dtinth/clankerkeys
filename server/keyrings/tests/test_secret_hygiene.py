"""Guards against the worst mistake: a key ending up somewhere it can be read.

If one of these fails, don't loosen it. Fix the code that leaked.
"""

import ast
import base64
import io
import json
import logging
import pickle
from pathlib import Path

import pytest
from django.db import connection
from django.test import override_settings

from keyrings.secrettypes import FileKey, KeyringScalar, MasterKey

from .helpers import random_file_key, wrap_x25519

APP_DIR = Path(__file__).resolve().parent.parent

# Each method that hands out raw secret bytes, and the only modules allowed to call it.
ALLOWED_EXPOSURES = {
    "expose_for_unwrap_response": {"views.py"},
    "expose_for_key_derivation": {"masterkey.py"},
    "expose_for_crypto": {"agecrypto.py"},
}


@pytest.mark.parametrize("cls,size", [(FileKey, 16), (MasterKey, 32), (KeyringScalar, 32)])
def test_secret_types_refuse_to_show_themselves(cls, size):
    raw = bytes(range(1, size + 1))
    secret = cls(raw)
    for text in (repr(secret), str(secret), f"{secret}", f"{secret!r}", "%s" % (secret,)):
        assert "redacted" in text
        assert raw.hex() not in text and base64.b64encode(raw).decode() not in text
    with pytest.raises(TypeError):
        bytes(secret)
    with pytest.raises(TypeError):
        pickle.dumps(secret)
    with pytest.raises(TypeError):
        json.dumps({"k": secret})
    with pytest.raises(ValueError):
        cls(raw + b"x")


def test_exposure_methods_are_only_called_where_allowed():
    offenders = []
    for path in APP_DIR.rglob("*.py"):
        if "tests" in path.parts or "migrations" in path.parts:
            continue
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in ALLOWED_EXPOSURES:
                if path.name not in ALLOWED_EXPOSURES[node.attr]:
                    offenders.append(f"{path.relative_to(APP_DIR)}:{node.lineno} {node.attr}")
    assert offenders == []


@pytest.mark.django_db
def test_file_key_never_reaches_logs_or_database(agent, keyring_alpha, approve):
    """Run real unwraps with every logger at DEBUG and SQL logging on, then look for the key."""
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    root = logging.getLogger()
    old_level = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    file_key = random_file_key()
    try:
        with override_settings(DEBUG=True):
            agent.request_access("alpha")
            approve(agent.data["session_id"])
            stanza = wrap_x25519(keyring_alpha.recipient, file_key)
            res = agent.unwrap("alpha", [stanza])
            assert res.status_code == 200
            agent.unwrap("beta", [stanza])  # an error path too
    finally:
        root.removeHandler(handler)
        root.setLevel(old_level)
    logs = stream.getvalue()
    assert "unwrap" in logs or "SELECT" in logs  # the capture worked
    dump = "\n".join(connection.connection.iterdump())
    forms = [file_key.hex(), base64.b64encode(file_key).decode().rstrip("=")]
    for form in forms:
        assert form not in logs
        assert form not in dump
