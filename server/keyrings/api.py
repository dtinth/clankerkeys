"""Authentication for the JSON API and the audit/cleanup helpers it uses."""

import json
import logging
import threading
import time

from django.conf import settings
from django.db import transaction
from django.http import JsonResponse
from django.utils import timezone

from . import signing
from .models import AuditEvent, Client, Session, hash_secret

logger = logging.getLogger(__name__)

SESSION_HEADER = "HTTP_CLANKERKEYS_SESSION"
TIMESTAMP_HEADER = "HTTP_CLANKERKEYS_TIMESTAMP"
SIGNATURE_HEADER = "HTTP_CLANKERKEYS_SIGNATURE"


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message

    def response(self) -> JsonResponse:
        return JsonResponse({"error": self.code, "message": self.message}, status=self.status)


def remote_addr(request) -> str:
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
    return (forwarded or request.META.get("REMOTE_ADDR", ""))[:200]


def audit(
    kind,
    *,
    allowed,
    outcome,
    request=None,
    client=None,
    connector=None,
    keyring_name="",
    session=None,
    actor="",
):
    requester = client or connector
    AuditEvent.objects.create(
        kind=kind,
        allowed=allowed,
        outcome=outcome,
        client_name=requester.name if requester else (session.requester_name if session else ""),
        keyring_name=keyring_name or (session.keyring.name if session else ""),
        session_ref=str(session.id) if session else "",
        actor=actor,
        remote_addr=remote_addr(request) if request is not None else "",
    )


def json_body(request) -> dict:
    try:
        body = json.loads(request.body or b"{}")
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ApiError(400, "bad_request", "request body must be JSON") from e
    if not isinstance(body, dict):
        raise ApiError(400, "bad_request", "request body must be a JSON object")
    return body


def authenticate_client(request) -> Client:
    header = request.META.get("HTTP_AUTHORIZATION", "")
    if not header:
        raise ApiError(
            401,
            "missing_client_credential",
            "no client credential: send Authorization: Bearer ckc_...",
        )
    credential = header[len("Bearer ") :] if header.startswith("Bearer ") else header
    client = Client.objects.filter(credential_hash=hash_secret(credential.strip())).first()
    if client is None or not client.is_active:
        raise ApiError(401, "invalid_client_credential", "unknown or inactive client credential")
    return client


def verify_request_signature(request, public_key: bytes) -> None:
    timestamp = request.META.get(TIMESTAMP_HEADER, "")
    signature = request.META.get(SIGNATURE_HEADER, "")
    if not timestamp.isdigit():
        raise ApiError(401, "bad_timestamp", "missing or malformed Clankerkeys-Timestamp")
    if abs(time.time() - int(timestamp)) > settings.SIGNATURE_MAX_SKEW_SECONDS:
        raise ApiError(401, "bad_timestamp", "Clankerkeys-Timestamp is too far from server time")
    message = signing.canonical_string(request.method, request.path, timestamp, request.body)
    if not signature or not signing.verify(public_key, signature, message):
        raise ApiError(401, "bad_signature", "request signature does not match the session key")


def authenticate_session(request) -> Session:
    """Find the session of a signed request.

    A session a Client asked for also needs that client's credential. A session a
    Connector asked for needs none (the agent never has one), but its connector must
    still be active. Either way the request must be signed with the session's key.
    """
    token = request.META.get(SESSION_HEADER, "")
    if not token:
        raise ApiError(
            401,
            "missing_session_token",
            "no session token: run `clankerkeys request` or `clankerkeys pickup` first",
        )
    session = (
        Session.objects.select_related("client", "connector__oauth_client", "keyring")
        .filter(token_hash=hash_secret(token.strip()))
        .first()
    )
    if session is None:
        raise ApiError(
            401,
            "invalid_session_token",
            "unknown session token (it may have expired or been deleted)",
        )
    if session.client_id is not None:
        client = authenticate_client(request)
        if session.client_id != client.id:
            raise ApiError(
                401,
                "invalid_session_token",
                "unknown session token (it may have expired or been deleted)",
            )
    elif not session.connector.is_active:
        raise ApiError(
            401, "connector_inactive", "the connector that asked for this session was turned off"
        )
    verify_request_signature(request, bytes(session.public_key))
    if session.is_stale():
        audit(
            AuditEvent.Kind.SESSION_EXPIRED,
            allowed=False,
            outcome="session_expired",
            request=request,
            session=session,
        )
        session.delete()
        raise ApiError(
            401, "session_expired", "this session was unused for too long and has been deleted"
        )
    return session


_last_purge = 0.0
_purge_lock = threading.Lock()
PURGE_INTERVAL_SECONDS = 600


def purge_stale_sessions(force: bool = False) -> int:
    """Delete stale sessions. Runs at most every 10 minutes per process unless forced."""
    global _last_purge
    with _purge_lock:
        if not force and time.monotonic() - _last_purge < PURGE_INTERVAL_SECONDS:
            return 0
        _last_purge = time.monotonic()
    now = timezone.now()
    pending_cutoff = now - timezone.timedelta(hours=settings.PENDING_SESSION_HOURS)
    idle_cutoff = now - timezone.timedelta(days=settings.SESSION_IDLE_DAYS)
    stale = (
        Session.objects.select_related("client", "keyring").filter(
            status=Session.Status.PENDING, created_at__lt=pending_cutoff
        )
        | Session.objects.select_related("client", "keyring")
        .exclude(status=Session.Status.PENDING)
        .filter(last_used_at__lt=idle_cutoff)
        | Session.objects.select_related("client", "keyring").filter(
            connector__isnull=False,
            public_key__isnull=True,
            created_at__lt=now - timezone.timedelta(seconds=settings.PICKUP_SECONDS),
        )
    )
    count = 0
    with transaction.atomic():
        for session in stale:
            audit(AuditEvent.Kind.SESSION_EXPIRED, allowed=False, outcome="purged", session=session)
            session.delete()
            count += 1
    purge_expired_oauth(now)
    if count:
        logger.info("deleted %d stale sessions", count)
    return count


def purge_expired_oauth(now) -> None:
    """Delete expired OAuth codes and tokens, and registrations nobody ever used."""
    from .models import OAuthClient, OAuthCode, OAuthToken

    OAuthCode.objects.filter(expires_at__lt=now).delete()
    OAuthToken.objects.filter(expires_at__lt=now).delete()
    OAuthClient.objects.filter(
        connectors__isnull=True, created_at__lt=now - timezone.timedelta(days=1)
    ).delete()
