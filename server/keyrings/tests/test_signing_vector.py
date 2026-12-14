import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from keyrings import signing

VECTOR = Path(__file__).resolve().parents[3] / "testdata" / "signing-vector.json"


def test_signing_vector_matches_go_client():
    v = json.loads(VECTOR.read_text())
    key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(v["seed_base64"]))
    pub = base64.b64decode(v["public_key_base64"])
    canonical = signing.canonical_string(v["method"], v["path"], v["timestamp"], v["body"].encode())
    assert canonical.decode() == v["canonical"]
    assert base64.b64encode(key.sign(canonical)).decode() == v["signature"]
    assert signing.verify(pub, v["signature"], canonical)
    assert signing.verification_code(pub) == v["verification_code"]
