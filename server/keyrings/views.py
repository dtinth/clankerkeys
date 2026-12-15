import logging

from django.conf import settings
from django.contrib.auth.decorators import login_required, permission_required
from django.db import connection
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from . import agecrypto, signing
from .api import (
    ApiError,
    audit,
    authenticate_client,
    authenticate_session,
    json_body,
    purge_stale_sessions,
    remote_addr,
    verify_request_signature,
)
from .models import AuditEvent, Keyring, Session, hash_secret

logger = logging.getLogger(__name__)

MAX_STANZAS = 64


def api_view(func):
    """JSON API views: no CSRF (no cookies are used), ApiError becomes a JSON error."""

    @csrf_exempt
    def wrapper(request, *args, **kwargs):
        try:
            return func(request, *args, **kwargs)
        except ApiError as e:
            return e.response()

    wrapper.__name__ = func.__name__
    return wrapper


def approve_url(request, session: Session) -> str:
    path = reverse("approve", args=[session.id])
    if settings.PUBLIC_URL:
        return settings.PUBLIC_URL + path
    return request.build_absolute_uri(path)


def session_json(request, session: Session) -> dict:
    data = {
        "session_id": str(session.id),
        "keyring": session.keyring.name,
        "recipient": session.keyring.recipient,
        "status": session.status,
        "verification_code": session.verification_code,
        "created_at": session.created_at.isoformat(),
        "last_used_at": session.last_used_at.isoformat(),
        "idle_days": settings.SESSION_IDLE_DAYS,
    }
    if session.status == Session.Status.PENDING:
        data["approve_url"] = approve_url(request, session)
    return data


def pickup_page(request):
    """Where a pickup link points. The code is in the fragment, so it never reaches us."""
    if request.method != "GET":
        return HttpResponse(status=405)
    return render(request, "keyrings/pickup.html")


@api_view
@require_POST
def pickup(request):
    """The CLI binds a connector's request to its key and gets the session token.

    The pickup code is the only credential (no client credential needed): it works
    once, within PICKUP_SECONDS of the request, and only for a pending request. The
    approval page can't approve a request until it has been picked up, so the person
    approves the key whose verification code the agent shows them.
    """
    body = json_body(request)
    code, label = body.get("pickup_code"), body.get("label", "")
    if not isinstance(code, str) or not code:
        raise ApiError(400, "bad_request", "pickup_code is required")
    if not isinstance(label, str):
        raise ApiError(400, "bad_request", "label must be a string")
    try:
        public_key = signing.parse_public_key(body.get("public_key", ""))
    except (TypeError, ValueError) as e:
        raise ApiError(400, "bad_request", str(e)) from e
    verify_request_signature(request, public_key)
    session = (
        Session.objects.select_related("connector__oauth_client", "keyring")
        .filter(pickup_hash=hash_secret(code.strip()))
        .first()
    )
    if session is None:
        raise ApiError(404, "invalid_pickup_code", "unknown pickup code")
    if session.picked_up_at is not None:
        audit(
            AuditEvent.Kind.SESSION_PICKED_UP,
            allowed=False,
            outcome="pickup_used",
            request=request,
            session=session,
        )
        raise ApiError(
            409,
            "pickup_used",
            "this pickup link was already used; ask for access again",
        )
    if session.status != Session.Status.PENDING:
        raise ApiError(403, f"session_{session.status}", f"this request was {session.status}")
    if session.is_stale():
        raise ApiError(
            410, "pickup_expired", "this pickup link expired after 15 minutes; ask for access again"
        )
    if not session.connector.is_active:
        raise ApiError(401, "connector_inactive", "the connector that asked was turned off")
    token = session.issue_token()
    now = timezone.now()
    # Only one pickup can win, even when two arrive at once.
    won = Session.objects.filter(id=session.id, picked_up_at__isnull=True).update(
        public_key=public_key,
        token_hash=session.token_hash,
        picked_up_at=now,
        label=label[:200],
        remote_addr=remote_addr(request),
    )
    if not won:
        raise ApiError(409, "pickup_used", "this pickup link was already used")
    session.refresh_from_db()
    audit(
        AuditEvent.Kind.SESSION_PICKED_UP,
        allowed=True,
        outcome="pending",
        request=request,
        session=session,
    )
    return JsonResponse({**session_json(request, session), "token": token}, status=201)


@require_GET
def healthz(request):
    with connection.cursor() as cursor:
        cursor.execute("SELECT 1")
    return HttpResponse("ok\n", content_type="text/plain")


@require_GET
def home(request):
    return render(request, "keyrings/home.html")


@api_view
@require_POST
def create_session(request):
    client = authenticate_client(request)
    purge_stale_sessions()
    body = json_body(request)
    name, reason = body.get("keyring"), body.get("reason")
    label = body.get("label", "")
    if not isinstance(name, str) or not name:
        raise ApiError(400, "bad_request", "keyring is required")
    if not isinstance(reason, str) or not reason.strip():
        raise ApiError(400, "bad_request", "reason is required: say why this session needs it")
    if not isinstance(label, str):
        raise ApiError(400, "bad_request", "label must be a string")
    try:
        public_key = signing.parse_public_key(body.get("public_key", ""))
    except (TypeError, ValueError) as e:
        raise ApiError(400, "bad_request", str(e)) from e
    # Proof that the caller holds the private half of the key it registers.
    verify_request_signature(request, public_key)
    keyring = Keyring.objects.filter(name=name).first()
    if keyring is None:
        raise ApiError(404, "keyring_not_found", f"no keyring named {name!r}")
    session = Session(
        client=client,
        keyring=keyring,
        public_key=public_key,
        reason=reason.strip()[:2000],
        label=label[:200],
        remote_addr=remote_addr(request),
    )
    token = session.issue_token()
    session.save()
    audit(
        AuditEvent.Kind.SESSION_REQUESTED,
        allowed=True,
        outcome="pending",
        request=request,
        session=session,
    )
    return JsonResponse({**session_json(request, session), "token": token}, status=201)


@api_view
@require_GET
def current_session(request):
    session = authenticate_session(request)
    return JsonResponse(session_json(request, session))


@api_view
@require_GET
def keyring_detail(request, name):
    authenticate_client(request)
    keyring = Keyring.objects.filter(name=name).first()
    if keyring is None:
        raise ApiError(404, "keyring_not_found", f"no keyring named {name!r}")
    return JsonResponse({"name": keyring.name, "recipient": keyring.recipient})


@csrf_exempt
@require_POST
def unwrap(request, name):
    session = None
    try:
        session = authenticate_session(request)
        purge_stale_sessions()
        if session.status == Session.Status.PENDING:
            raise ApiError(
                403,
                "session_pending",
                "this session is waiting for approval: run `clankerkeys wait`",
            )
        if session.status == Session.Status.DENIED:
            raise ApiError(403, "session_denied", "access for this session was denied")
        if session.status == Session.Status.REVOKED:
            raise ApiError(403, "session_revoked", "access for this session was revoked")
        if session.keyring.name != name:
            raise ApiError(
                403,
                "wrong_keyring",
                f"this session is for keyring {session.keyring.name!r}, not {name!r}",
            )
        body = json_body(request)
        raw_stanzas = body.get("stanzas")
        if not isinstance(raw_stanzas, list) or not 0 < len(raw_stanzas) <= MAX_STANZAS:
            raise ApiError(400, "bad_request", f"stanzas must be a list of 1-{MAX_STANZAS}")
        try:
            stanzas = [agecrypto.Stanza.from_json(s) for s in raw_stanzas]
            file_key = agecrypto.unwrap_x25519(
                session.keyring.open_private_key(), session.keyring.recipient, stanzas
            )
        except agecrypto.StanzaError as e:
            raise ApiError(400, "bad_stanza", str(e)) from e
        if file_key is None:
            raise ApiError(
                422, "no_matching_stanza", f"no X25519 stanza in this file is for keyring {name!r}"
            )
        session.last_used_at = timezone.now()
        session.save(update_fields=["last_used_at"])
        audit(AuditEvent.Kind.UNWRAP, allowed=True, outcome="ok", request=request, session=session)
        return JsonResponse({"file_key": file_key.expose_for_unwrap_response()})
    except ApiError as e:
        audit(
            AuditEvent.Kind.UNWRAP,
            allowed=False,
            outcome=e.code,
            request=request,
            keyring_name=name,
            session=session,
        )
        return e.response()


@login_required(login_url="admin:login")
@permission_required("keyrings.approve_session", raise_exception=True)
@require_GET
def pending_sessions(request):
    sessions = Session.objects.select_related(
        "client", "connector__oauth_client", "keyring"
    ).filter(status=Session.Status.PENDING)
    return render(request, "keyrings/pending.html", {"sessions": sessions})


@login_required(login_url="admin:login")
@permission_required("keyrings.approve_session", raise_exception=True)
@require_http_methods(["GET", "POST"])
def approve(request, session_id):
    session = get_object_or_404(
        Session.objects.select_related("client", "connector__oauth_client", "keyring"),
        id=session_id,
    )
    expired = session.status == Session.Status.PENDING and session.is_stale()
    if request.method == "POST":
        action = request.POST.get("action")
        if session.status != Session.Status.PENDING or expired or action not in ("approve", "deny"):
            return redirect("approve", session_id=session.id)
        if action == "approve" and session.awaiting_pickup:
            # Nothing to approve yet: no key is bound to this request.
            return redirect("approve", session_id=session.id)
        now = timezone.now()
        session.status = Session.Status.APPROVED if action == "approve" else Session.Status.DENIED
        session.decided_at = now
        session.decided_by = request.user.get_username()
        session.last_used_at = now
        session.save(update_fields=["status", "decided_at", "decided_by", "last_used_at"])
        kind = (
            AuditEvent.Kind.SESSION_APPROVED
            if action == "approve"
            else AuditEvent.Kind.SESSION_DENIED
        )
        audit(
            kind,
            allowed=action == "approve",
            outcome=session.status,
            request=request,
            session=session,
            actor=session.decided_by,
        )
        return redirect("approve", session_id=session.id)
    return render(
        request,
        "keyrings/approve.html",
        {
            "session": session,
            "expired": expired,
            "idle_days": settings.SESSION_IDLE_DAYS,
        },
    )
