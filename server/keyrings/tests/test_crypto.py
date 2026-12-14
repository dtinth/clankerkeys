import base64
import shutil
import subprocess

import pytest

from keyrings import agecrypto, bech32
from keyrings.masterkey import MasterKeyError, parse_master_key

from .helpers import random_file_key, wrap_x25519

MK = parse_master_key(base64.b64encode(b"m" * 32).decode())
OTHER_MK = parse_master_key(base64.b64encode(b"n" * 32).decode())


def test_seal_roundtrip_and_binding():
    recipient, scalar = agecrypto.generate_identity()
    sealed = agecrypto.seal_scalar(MK, recipient, scalar)
    assert agecrypto.open_scalar(MK, recipient, sealed) == scalar
    with pytest.raises(ValueError, match="wrong master key"):
        agecrypto.open_scalar(OTHER_MK, recipient, sealed)
    other_recipient, _ = agecrypto.generate_identity()
    with pytest.raises(ValueError):
        agecrypto.open_scalar(MK, other_recipient, sealed)


def test_unwrap_own_wrapping():
    recipient, scalar = agecrypto.generate_identity()
    key = random_file_key()
    stanza = agecrypto.Stanza.from_json(wrap_x25519(recipient, key))
    got = agecrypto.unwrap_x25519(scalar, recipient, [stanza])
    assert got is not None and got.expose_for_unwrap_response() == base64.b64encode(key).decode()


def test_master_key_validation():
    with pytest.raises(MasterKeyError):
        parse_master_key("not base64!")
    with pytest.raises(MasterKeyError):
        parse_master_key(base64.b64encode(b"short").decode())


def test_bech32_roundtrip_and_errors():
    s = bech32.encode("age", bytes(range(32)))
    assert bech32.decode(s) == ("age", bytes(range(32)))
    assert bech32.decode(s.upper()) == ("age", bytes(range(32)))
    with pytest.raises(ValueError):
        bech32.decode(s[:-1] + ("q" if s[-1] != "q" else "p"))


@pytest.mark.skipif(
    shutil.which("age") is None or shutil.which("age-keygen") is None,
    reason="age CLI not installed",
)
def test_interop_with_age_cli(tmp_path):
    """A file encrypted by the real age CLI unwraps here, and our key format matches age's."""
    keyfile = tmp_path / "key.txt"
    subprocess.run(["age-keygen", "-o", str(keyfile)], check=True, capture_output=True)
    secret = next(
        line for line in keyfile.read_text().splitlines() if line.startswith("AGE-SECRET-KEY-1")
    )
    scalar = agecrypto.parse_age_secret_key(secret)
    recipient = agecrypto.recipient_for_scalar(scalar)
    expected = subprocess.run(
        ["age-keygen", "-y", str(keyfile)], check=True, capture_output=True, text=True
    ).stdout.strip()
    assert recipient == expected
    ct = subprocess.run(
        ["age", "-r", recipient], input=b"hello", check=True, capture_output=True
    ).stdout
    header = ct.split(b"\n---")[0].decode().split("\n")[1:]
    stanzas, i = [], 0
    while i < len(header):
        parts = header[i].split(" ")
        body_lines = []
        i += 1
        while True:
            body_lines.append(header[i])
            i += 1
            if len(body_lines[-1]) < 64:
                break
        stanzas.append({"type": parts[1], "args": parts[2:], "body": "".join(body_lines)})
    key = agecrypto.unwrap_x25519(
        scalar, recipient, [agecrypto.Stanza.from_json(s) for s in stanzas]
    )
    assert key is not None
