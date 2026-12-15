"""The MCP endpoint (streamable HTTP, JSON responses only), for Claude as a connector.

A connector can do two things: list keyrings, and ask for access to one. Asking returns
an approval link for the person and a one-time pickup link for the CLI. The CLI binds
the request to a key it makes on the agent's machine; only then can it be approved.
No tool ever returns a file key, a session token or anything else that decrypts.
"""

import json
import logging
from urllib.parse import urlsplit

from django.conf import settings
from django.http import HttpResponse, JsonResponse
from django.views.decorators.csrf import csrf_exempt

from .api import audit, purge_stale_sessions
from .models import AuditEvent, Connector, Keyring, Session
from .oauth import Unauthorized, authenticate_bearer
from .views import approve_url

logger = logging.getLogger(__name__)

PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26"]
PACKSLIP_PIN = "ps1_wkmmqsplmg45vefytbympmrndi"
INSTALL_COMMAND = f"packslip install github.com/dtinth/clankerkeys --pin {PACKSLIP_PIN}"

INSTRUCTIONS = f"""clankerkeys holds age keyrings. Secrets encrypted to a keyring (for example in \
fnox.toml) can be decrypted on your machine once the user approves your session.

To get access: call request_access, then run the `clankerkeys pickup` command it gives \
you on the machine that will decrypt, then send the user the approval link and the \
verification code that the command prints. After approval, fnox and age decrypt as usual.

Your machine needs network access to {{url}}. Install the CLI with packslip \
(https://packslip.dev): {INSTALL_COMMAND}"""

TOOLS = [
    {
        "name": "list_keyrings",
        "title": "List keyrings",
        "description": "List the keyrings on this server, with their age recipients.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
    },
    {
        "name": "request_access",
        "title": "Ask for access to a keyring",
        "description": (
            "Ask the user for access to one keyring, for this agent session. Returns an "
            "approval link for the user and a one-time pickup link for the clankerkeys CLI. "
            "Run `clankerkeys pickup` with the pickup link first, then give the user the "
            "approval link and the verification code the CLI prints."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "keyring": {"type": "string", "description": "Keyring name"},
                "reason": {
                    "type": "string",
                    "description": "Why this session needs it. Shown to the user.",
                },
            },
            "required": ["keyring", "reason"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
]


class RpcError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code, self.message = code, message


def _tool_result(text: str, structured: dict | None = None, is_error: bool = False) -> dict:
    out = {"content": [{"type": "text", "text": text}], "isError": is_error}
    if structured is not None:
        out["structuredContent"] = structured
    return out


def pickup_url(code: str) -> str:
    # The code goes in the fragment, which browsers and proxies never send to a server.
    return f"{settings.PUBLIC_URL}/pickup#{code}"


def list_keyrings(request, connector: Connector, args: dict) -> dict:
    keyrings = [
        {"name": k.name, "description": k.description, "recipient": k.recipient}
        for k in Keyring.objects.all()
    ]
    if not keyrings:
        return _tool_result("There are no keyrings yet.", {"keyrings": []})
    lines = [
        f"- {k['name']}: {k['recipient']}" + (f" ({k['description']})" if k["description"] else "")
        for k in keyrings
    ]
    return _tool_result("Keyrings:\n" + "\n".join(lines), {"keyrings": keyrings})


def request_access(request, connector: Connector, args: dict) -> dict:
    name, reason = args.get("keyring"), args.get("reason")
    if not isinstance(name, str) or not name:
        raise RpcError(-32602, "keyring is required")
    if not isinstance(reason, str) or not reason.strip():
        raise RpcError(-32602, "reason is required: say why this session needs it")
    purge_stale_sessions()
    keyring = Keyring.objects.filter(name=name).first()
    if keyring is None:
        names = ", ".join(Keyring.objects.values_list("name", flat=True)) or "none"
        return _tool_result(f"There is no keyring named {name!r}. Keyrings: {names}.", None, True)
    session = Session(connector=connector, keyring=keyring, reason=reason.strip()[:2000])
    code = session.issue_pickup_code()
    session.save()
    audit(
        AuditEvent.Kind.SESSION_REQUESTED,
        allowed=True,
        outcome="pending",
        request=request,
        session=session,
    )
    link, pickup = approve_url(request, session), pickup_url(code)
    text = f"""Created an access request for keyring "{keyring.name}" (session \
{session.short_id}). Nothing can be decrypted until the user approves it.

1. On the machine that will decrypt, run:
   clankerkeys pickup '{pickup}'
   It makes a key there, binds this request to it, prints a verification code and waits \
for approval. The pickup link works once and expires in \
{settings.PICKUP_SECONDS // 60} minutes.
2. Send the user this approval link, with the verification code from step 1:
   {link}

If clankerkeys isn't installed: {INSTALL_COMMAND}"""
    return _tool_result(
        text,
        {
            "session_id": str(session.id),
            "keyring": keyring.name,
            "recipient": keyring.recipient,
            "status": session.status,
            "approve_url": link,
            "pickup_url": pickup,
            "pickup_expires_at": session.pickup_expires_at().isoformat(),
            "pickup_command": f"clankerkeys pickup '{pickup}'",
            "install_command": INSTALL_COMMAND,
        },
    )


TOOL_HANDLERS = {"list_keyrings": list_keyrings, "request_access": request_access}


def handle(request, connector: Connector, message: dict):
    """Run one JSON-RPC request. Returns the result, or None for a notification."""
    method = message.get("method")
    params = message.get("params") or {}
    if not isinstance(params, dict):
        raise RpcError(-32602, "params must be an object")
    if method == "initialize":
        asked = params.get("protocolVersion")
        version = asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
        return {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {
                "name": "clankerkeys",
                "title": "clankerkeys",
                "version": settings.VERSION,
            },
            "instructions": INSTRUCTIONS.format(url=settings.PUBLIC_URL),
        }
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        handler = TOOL_HANDLERS.get(params.get("name"))
        if handler is None:
            raise RpcError(-32602, f"unknown tool {params.get('name')!r}")
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            raise RpcError(-32602, "arguments must be an object")
        return handler(request, connector, args)
    raise RpcError(-32601, f"method {method!r} is not supported")


def _origin_allowed(request) -> bool:
    """Refuse browser requests from other sites (DNS rebinding, CSRF)."""
    origin = request.META.get("HTTP_ORIGIN")
    if not origin:
        return True
    ours = urlsplit(settings.PUBLIC_URL)
    return origin == f"{ours.scheme}://{ours.netloc}"


def _rpc_error(id_, code: int, message: str, status: int = 200) -> JsonResponse:
    return JsonResponse(
        {"jsonrpc": "2.0", "id": id_, "error": {"code": code, "message": message}}, status=status
    )


@csrf_exempt
def endpoint(request):
    if request.method != "POST":
        res = HttpResponse(status=405)
        res["Allow"] = "POST"
        return res
    if not _origin_allowed(request):
        return HttpResponse("origin not allowed\n", status=403, content_type="text/plain")
    try:
        connector = authenticate_bearer(request)
    except Unauthorized as e:
        return e.response()
    try:
        message = json.loads(request.body)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _rpc_error(None, -32700, "parse error", status=400)
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or "method" not in message:
        return _rpc_error(None, -32600, "expected one JSON-RPC 2.0 request", status=400)
    is_notification = "id" not in message
    try:
        result = handle(request, connector, message)
    except RpcError as e:
        if is_notification:
            return HttpResponse(status=202)
        return _rpc_error(message["id"], e.code, e.message)
    if is_notification:
        return HttpResponse(status=202)
    return JsonResponse({"jsonrpc": "2.0", "id": message["id"], "result": result})
