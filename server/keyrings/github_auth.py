"""Admin sign-in with GitHub.

Only GitHub usernames in CLANKERKEYS_ADMIN_GITHUB_USERS may sign in, and they become
superusers. Accounts are linked by GitHub's numeric id, so a renamed account keeps
its user. Password sign-in is off while GitHub is set up, unless
CLANKERKEYS_ALLOW_PASSWORD_LOGIN=1.
"""

import json
import logging
import secrets
import urllib.error
import urllib.parse
import urllib.request

from django.conf import settings
from django.contrib import admin
from django.contrib.auth import get_user_model, login, logout
from django.db import transaction
from django.http import HttpResponseRedirect
from django.shortcuts import render
from django.urls import reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.http import require_GET

from .api import audit
from .models import AuditEvent, GitHubAccount

logger = logging.getLogger(__name__)

AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
TOKEN_URL = "https://github.com/login/oauth/access_token"  # noqa: S105 (a URL, not a secret)
USER_URL = "https://api.github.com/user"
STATE_KEY = "clankerkeys_github_state"
NEXT_KEY = "clankerkeys_github_next"
CALLBACK_PATH = "/accounts/github/login/callback/"


class GitHubError(Exception):
    pass


def github_enabled() -> bool:
    return bool(settings.GITHUB_CLIENT_ID and settings.GITHUB_CLIENT_SECRET)


def password_login_allowed() -> bool:
    return settings.ALLOW_PASSWORD_LOGIN or not github_enabled()


def is_allowed(login_name: str) -> bool:
    allowed = {u.lower() for u in settings.ADMIN_GITHUB_USERS}
    return bool(login_name) and login_name.lower() in allowed


def callback_url() -> str:
    return settings.PUBLIC_URL + CALLBACK_PATH


# --- Calls to GitHub. Tests replace these two functions. ---------------------------


def exchange_code(code: str) -> str:
    """Trade the code GitHub sent back for an access token."""
    data = urllib.parse.urlencode(
        {
            "client_id": settings.GITHUB_CLIENT_ID,
            "client_secret": settings.GITHUB_CLIENT_SECRET,
            "code": code,
            "redirect_uri": callback_url(),
        }
    ).encode()
    req = urllib.request.Request(  # noqa: S310 (fixed https URL)
        TOKEN_URL, data=data, headers={"Accept": "application/json"}
    )
    body = _fetch_json(req)
    token = body.get("access_token")
    if not token:
        raise GitHubError(f"GitHub refused the code: {body.get('error', 'no access_token')}")
    return token


def fetch_user(token: str) -> dict:
    """Return GitHub's {"id": int, "login": str} for the signed-in account."""
    req = urllib.request.Request(  # noqa: S310 (fixed https URL)
        USER_URL,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "clankerkeys",
        },
    )
    body = _fetch_json(req)
    if not isinstance(body.get("id"), int) or not isinstance(body.get("login"), str):
        raise GitHubError("GitHub's user response had no id or login")
    return {"id": body["id"], "login": body["login"]}


def _fetch_json(req) -> dict:
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310
            body = json.load(resp)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
        raise GitHubError(f"could not reach GitHub: {type(e).__name__}") from e
    if not isinstance(body, dict):
        raise GitHubError("unexpected response from GitHub")
    return body


# --- Views ---------------------------------------------------------------------------


def _safe_next(request, value) -> str:
    if value and url_has_allowed_host_and_scheme(
        value, allowed_hosts={request.get_host()}, require_https=request.is_secure()
    ):
        return value
    return reverse("admin:index")


@never_cache
@csrf_protect
def login_page(request):
    """Replaces the admin's login page: GitHub, plus password sign-in where allowed."""
    next_url = request.POST.get("next") or request.GET.get("next") or ""
    if request.user.is_authenticated and request.user.is_staff:
        return HttpResponseRedirect(_safe_next(request, next_url))
    if password_login_allowed():
        return admin.site.login(
            request,
            extra_context={"github_enabled": github_enabled(), "github_next": next_url},
        )
    if request.method == "POST":
        return render(
            request,
            "keyrings/login.html",
            {"next": next_url, "error": "Password sign-in is turned off. Use GitHub."},
            status=403,
        )
    return render(request, "keyrings/login.html", {"next": next_url})


@require_GET
def github_start(request):
    if not github_enabled():
        return _refused(request, "GitHub sign-in isn't set up on this server.", status=404)
    state = secrets.token_urlsafe(32)
    request.session[STATE_KEY] = state
    request.session[NEXT_KEY] = _safe_next(request, request.GET.get("next"))
    query = urllib.parse.urlencode(
        {
            "client_id": settings.GITHUB_CLIENT_ID,
            "redirect_uri": callback_url(),
            "state": state,
            "allow_signup": "false",
        }
    )
    return HttpResponseRedirect(f"{AUTHORIZE_URL}?{query}")


@require_GET
@never_cache
def github_callback(request):
    if not github_enabled():
        return _refused(request, "GitHub sign-in isn't set up on this server.", status=404)
    expected = request.session.pop(STATE_KEY, None)
    next_url = request.session.pop(NEXT_KEY, None) or reverse("admin:index")
    got = request.GET.get("state", "")
    if not expected or not secrets.compare_digest(expected, got):
        return _refused(request, "This sign-in link is stale. Start again.", status=400)
    if request.GET.get("error"):
        return _refused(request, "GitHub sign-in was cancelled.", status=400)
    code = request.GET.get("code", "")
    if not code:
        return _refused(request, "GitHub didn't send a sign-in code.", status=400)
    try:
        gh_user = fetch_user(exchange_code(code))
    except GitHubError as e:
        logger.warning("GitHub sign-in failed: %s", e)
        return _refused(request, "Couldn't finish signing in with GitHub. Try again.", status=502)

    login_name = gh_user["login"]
    if not is_allowed(login_name):
        audit(
            AuditEvent.Kind.SIGN_IN_REFUSED,
            allowed=False,
            outcome="not_in_allowlist",
            request=request,
            actor=f"github:{login_name}",
        )
        return _refused(
            request, f"GitHub user {login_name} isn't allowed to sign in here.", status=403
        )

    user = _user_for(gh_user)
    login(request, user, backend="django.contrib.auth.backends.ModelBackend")
    audit(
        AuditEvent.Kind.SIGNED_IN,
        allowed=True,
        outcome="ok",
        request=request,
        actor=f"github:{login_name}",
    )
    return HttpResponseRedirect(_safe_next(request, next_url))


@transaction.atomic
def _user_for(gh_user: dict):
    User = get_user_model()
    account = (
        GitHubAccount.objects.select_for_update()
        .select_related("user")
        .filter(github_id=gh_user["id"])
        .first()
    )
    if account is None:
        user = User(username=_free_username(User, gh_user["login"]))
        user.set_unusable_password()
        user.save()
        account = GitHubAccount(user=user, github_id=gh_user["id"])
    user = account.user
    user.is_active = user.is_staff = user.is_superuser = True
    user.save(update_fields=["is_active", "is_staff", "is_superuser"])
    account.login = gh_user["login"]
    account.last_signed_in_at = timezone.now()
    account.save()
    return user


def _free_username(User, login_name: str) -> str:
    base = f"{login_name}@github"[:140]
    name, n = base, 1
    while User.objects.filter(username=name).exists():
        n += 1
        name = f"{base}-{n}"
    return name


def _refused(request, message, *, status):
    return render(request, "keyrings/login.html", {"error": message, "next": ""}, status=status)


# --- Middleware ----------------------------------------------------------------------


class AdminSignInPolicyMiddleware:
    """Signs out anyone the current settings no longer allow.

    A GitHub user removed from CLANKERKEYS_ADMIN_GITHUB_USERS, or a password user once
    password sign-in is turned off, is signed out on their next request.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated and not self._still_allowed(user):
            logout(request)
        return self.get_response(request)

    @staticmethod
    def _still_allowed(user) -> bool:
        account = GitHubAccount.objects.filter(user=user).only("login").first()
        if account is not None:
            return github_enabled() and is_allowed(account.login)
        return password_login_allowed()
