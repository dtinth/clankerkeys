import json

import pytest
from django.utils import timezone

from keyrings.models import AuditEvent, Client, Session

from .helpers import AgentSession, random_file_key, wrap_x25519

pytestmark = pytest.mark.django_db


def test_full_flow_request_approve_unwrap(agent, keyring_alpha, approve):
    res = agent.request_access("alpha", reason="deploy the ezer staging app")
    assert res.status_code == 201, res.content
    data = res.json()
    assert data["status"] == "pending"
    assert data["token"].startswith("cks_")
    assert data["approve_url"].startswith("https://keys.example.test/approve/")
    assert data["recipient"] == keyring_alpha.recipient

    file_key = random_file_key()
    stanza = wrap_x25519(keyring_alpha.recipient, file_key)
    assert agent.unwrap("alpha", [stanza]).json()["error"] == "session_pending"

    page = approve(data["session_id"])
    assert data["verification_code"] in page.content.decode()
    assert agent.current().json()["status"] == "approved"

    res = agent.unwrap("alpha", [stanza])
    assert res.status_code == 200, res.content
    import base64

    assert base64.b64decode(res.json()["file_key"]) == file_key


def test_unwrap_picks_the_stanza_for_this_keyring(agent, keyring_alpha, keyring_beta, approve):
    agent.request_access("alpha")
    approve(agent.data["session_id"])
    file_key = random_file_key()
    stanzas = [
        wrap_x25519(keyring_beta.recipient, file_key),
        {"type": "scrypt", "args": ["x", "10"], "body": ""},
        wrap_x25519(keyring_alpha.recipient, file_key),
    ]
    import base64

    assert base64.b64decode(agent.unwrap("alpha", stanzas).json()["file_key"]) == file_key


def test_no_matching_stanza(agent, keyring_alpha, keyring_beta, approve):
    agent.request_access("alpha")
    approve(agent.data["session_id"])
    res = agent.unwrap("alpha", [wrap_x25519(keyring_beta.recipient, random_file_key())])
    assert res.status_code == 422
    assert res.json()["error"] == "no_matching_stanza"


def test_wrong_keyring(agent, keyring_alpha, keyring_beta, approve):
    agent.request_access("alpha")
    approve(agent.data["session_id"])
    res = agent.unwrap("beta", [wrap_x25519(keyring_beta.recipient, random_file_key())])
    assert res.status_code == 403
    assert res.json()["error"] == "wrong_keyring"


def test_denied(agent, keyring_alpha, approve):
    agent.request_access("alpha")
    approve(agent.data["session_id"], "deny")
    res = agent.unwrap("alpha", [wrap_x25519(keyring_alpha.recipient, random_file_key())])
    assert (res.status_code, res.json()["error"]) == (403, "session_denied")


def test_revoked(agent, keyring_alpha, approve):
    agent.request_access("alpha")
    approve(agent.data["session_id"])
    Session.objects.filter(id=agent.data["session_id"]).update(status="revoked")
    res = agent.unwrap("alpha", [wrap_x25519(keyring_alpha.recipient, random_file_key())])
    assert (res.status_code, res.json()["error"]) == (403, "session_revoked")


def test_stale_session_is_refused_and_deleted(agent, keyring_alpha, approve):
    agent.request_access("alpha")
    approve(agent.data["session_id"])
    stanza = wrap_x25519(keyring_alpha.recipient, random_file_key())
    assert agent.unwrap("alpha", [stanza]).status_code == 200
    Session.objects.update(last_used_at=timezone.now() - timezone.timedelta(days=91))
    res = agent.unwrap("alpha", [stanza])
    assert (res.status_code, res.json()["error"]) == (401, "session_expired")
    assert not Session.objects.exists()


def test_used_session_stays_fresh(agent, keyring_alpha, approve):
    agent.request_access("alpha")
    approve(agent.data["session_id"])
    Session.objects.update(last_used_at=timezone.now() - timezone.timedelta(days=89))
    stanza = wrap_x25519(keyring_alpha.recipient, random_file_key())
    assert agent.unwrap("alpha", [stanza]).status_code == 200
    s = Session.objects.get()
    assert s.last_used_at > timezone.now() - timezone.timedelta(minutes=1)


def test_purge_deletes_other_stale_sessions(client, credential, keyring_alpha, approve):
    from keyrings.api import purge_stale_sessions

    old = AgentSession(client, credential)
    old.request_access("alpha")
    pending = AgentSession(client, credential)
    pending.request_access("alpha")
    Session.objects.filter(id=old.data["session_id"]).update(
        status="approved", last_used_at=timezone.now() - timezone.timedelta(days=100)
    )
    Session.objects.filter(id=pending.data["session_id"]).update(
        created_at=timezone.now() - timezone.timedelta(hours=25)
    )
    fresh = AgentSession(client, credential)
    fresh.request_access("alpha")
    assert purge_stale_sessions(force=True) == 2
    assert list(Session.objects.values_list("id", flat=True)) == [
        __import__("uuid").UUID(fresh.data["session_id"])
    ]


@pytest.mark.parametrize(
    "credential_value, code",
    [
        (None, "missing_client_credential"),
        ("ckc_wrong", "invalid_client_credential"),
    ],
)
def test_client_credential_required(
    client, credential, keyring_alpha, approve, credential_value, code
):
    agent = AgentSession(client, credential)
    agent.request_access("alpha")
    approve(agent.data["session_id"])
    agent.credential = credential_value
    res = agent.unwrap("alpha", [wrap_x25519(keyring_alpha.recipient, random_file_key())])
    assert (res.status_code, res.json()["error"]) == (401, code)
    assert agent.request_access("alpha").json()["error"] == code


def test_inactive_client(agent, keyring_alpha):
    Client.objects.update(is_active=False)
    assert agent.request_access("alpha").json()["error"] == "invalid_client_credential"


def test_client_credential_alone_cannot_unwrap(agent, keyring_alpha):
    res = agent.unwrap("alpha", [wrap_x25519(keyring_alpha.recipient, random_file_key())])
    assert (res.status_code, res.json()["error"]) == (401, "missing_session_token")


def test_wrong_session_token(agent, keyring_alpha, approve):
    agent.request_access("alpha")
    approve(agent.data["session_id"])
    agent.token = "cks_not-the-token"
    res = agent.unwrap("alpha", [wrap_x25519(keyring_alpha.recipient, random_file_key())])
    assert (res.status_code, res.json()["error"]) == (401, "invalid_session_token")


def test_session_token_of_another_client(client, agent, keyring_alpha, approve):
    agent.request_access("alpha")
    approve(agent.data["session_id"])
    other = Client(name="other-env")
    agent.credential = other.issue_credential()
    other.save()
    res = agent.unwrap("alpha", [wrap_x25519(keyring_alpha.recipient, random_file_key())])
    assert (res.status_code, res.json()["error"]) == (401, "invalid_session_token")


def test_signature_from_another_key(agent, keyring_alpha, approve):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    agent.request_access("alpha")
    approve(agent.data["session_id"])
    res = agent.unwrap(
        "alpha",
        [wrap_x25519(keyring_alpha.recipient, random_file_key())],
        key=Ed25519PrivateKey.generate(),
    )
    assert (res.status_code, res.json()["error"]) == (401, "bad_signature")


def test_old_timestamp(agent, keyring_alpha, approve):
    import time

    agent.request_access("alpha")
    approve(agent.data["session_id"])
    res = agent.unwrap(
        "alpha",
        [wrap_x25519(keyring_alpha.recipient, random_file_key())],
        timestamp=int(time.time()) - 3600,
    )
    assert (res.status_code, res.json()["error"]) == (401, "bad_timestamp")


def test_signature_covers_the_body(agent, keyring_alpha, approve):
    agent.request_access("alpha")
    approve(agent.data["session_id"])
    path = "/v1/keyrings/alpha/unwrap"
    signed = json.dumps({"stanzas": []}).encode()
    sent = json.dumps(
        {"stanzas": [wrap_x25519(keyring_alpha.recipient, random_file_key())]}
    ).encode()
    res = agent.http.post(
        path, sent, content_type="application/json", **agent.headers("POST", path, signed)
    )
    assert res.json()["error"] == "bad_signature"


def test_request_needs_proof_of_key(client, credential, keyring_alpha):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    agent = AgentSession(client, credential)
    body = json.dumps(
        {"keyring": "alpha", "public_key": agent.public_key_b64, "reason": "x"}
    ).encode()
    res = client.post(
        "/v1/sessions",
        body,
        content_type="application/json",
        **agent.headers(
            "POST", "/v1/sessions", body, token=False, key=Ed25519PrivateKey.generate()
        ),
    )
    assert res.json()["error"] == "bad_signature"
    assert not Session.objects.exists()


def test_request_validation(agent, keyring_alpha):
    assert agent.request_access("nope").json()["error"] == "keyring_not_found"
    assert agent.request_access("alpha", reason=" ").json()["error"] == "bad_request"
    assert agent.request_access("alpha", public_key="AAAA").json()["error"] == "bad_request"


def test_bad_stanzas(agent, keyring_alpha, approve):
    agent.request_access("alpha")
    approve(agent.data["session_id"])
    assert agent.unwrap("alpha", []).json()["error"] == "bad_request"
    bad = {"type": "X25519", "args": ["!!"], "body": "AAAA"}
    assert agent.unwrap("alpha", [bad]).json()["error"] == "bad_stanza"


def test_keyring_detail(agent, keyring_alpha):
    res = agent.http.get("/v1/keyrings/alpha", HTTP_AUTHORIZATION=f"Bearer {agent.credential}")
    assert res.json() == {"name": "alpha", "recipient": keyring_alpha.recipient}
    assert agent.http.get("/v1/keyrings/alpha").status_code == 401


def test_every_unwrap_is_audited(agent, keyring_alpha, approve):
    agent.request_access("alpha")
    stanza = wrap_x25519(keyring_alpha.recipient, random_file_key())
    agent.unwrap("alpha", [stanza])
    approve(agent.data["session_id"])
    agent.unwrap("alpha", [stanza])
    events = list(
        AuditEvent.objects.order_by("created_at", "id").values_list(
            "kind", "allowed", "outcome", "client_name", "keyring_name"
        )
    )
    assert events == [
        ("session_requested", True, "pending", "cloud-env", "alpha"),
        ("unwrap", False, "session_pending", "cloud-env", "alpha"),
        ("session_approved", True, "approved", "cloud-env", "alpha"),
        ("unwrap", True, "ok", "cloud-env", "alpha"),
    ]


def test_approval_page_needs_login_and_permission(client, agent, keyring_alpha):
    from django.contrib.auth.models import User

    agent.request_access("alpha")
    url = f"/approve/{agent.data['session_id']}/"
    res = client.get(url)
    assert res.status_code == 302 and "/admin/login/" in res["Location"]
    client.force_login(User.objects.create_user("nobody"))
    assert client.get(url).status_code == 403
    assert client.post(url, {"action": "approve"}).status_code == 403
    assert Session.objects.get().status == "pending"


def test_decided_session_cannot_be_redecided(agent, keyring_alpha, approve):
    agent.request_access("alpha")
    approve(agent.data["session_id"], "deny")
    approve(agent.data["session_id"], "approve")
    assert Session.objects.get().status == "denied"


def test_expired_pending_request_cannot_be_approved(agent, keyring_alpha, approve):
    agent.request_access("alpha")
    Session.objects.update(created_at=timezone.now() - timezone.timedelta(hours=25))
    page = approve(agent.data["session_id"])
    assert "expired" in page.content.decode()
    assert Session.objects.get().status == "pending"


def test_healthz(client, db):
    assert client.get("/healthz").content == b"ok\n"
