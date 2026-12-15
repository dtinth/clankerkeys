"""Settings for the clankerkeys server. Everything comes from environment variables.

CLANKERKEYS_MASTER_KEY   32 random bytes, base64. Encrypts keyring private keys at
                         rest, and Django's SECRET_KEY is derived from it.
                         Make one with: python manage.py generate_master_key
CLANKERKEYS_PUBLIC_URL   The URL people reach the server at, e.g. https://keys.example.com.
                         Used for approval links, ALLOWED_HOSTS and CSRF.
CLANKERKEYS_ALLOWED_HOSTS  Extra comma-separated host names (optional).
CLANKERKEYS_DB_PATH      SQLite file path. Default /data/clankerkeys.sqlite3.
CLANKERKEYS_SESSION_IDLE_DAYS  Sessions unused for this many days stop working. Default 90.
CLANKERKEYS_TRUST_X_FORWARDED_PROTO  "1" (default) when behind a TLS-terminating proxy.
CLANKERKEYS_OAUTH_REDIRECT_URIS  Redirect URIs an MCP client may register with, comma-
                         separated. Default: Claude's https://claude.ai/api/mcp/auth_callback.
CLANKERKEYS_OAUTH_ALLOW_LOOPBACK  "1" to also allow http://localhost:<port>/callback and
                         http://127.0.0.1:<port>/callback (Claude Code). Default "0".
CLANKERKEYS_DEBUG        "1" for local development only.
"""

import os
from pathlib import Path
from urllib.parse import urlsplit

from keyrings.masterkey import derive_django_secret_key, load_master_key_from_env

BASE_DIR = Path(__file__).resolve().parent.parent

DEBUG = os.environ.get("CLANKERKEYS_DEBUG") == "1"

MASTER_KEY = load_master_key_from_env()
SECRET_KEY = derive_django_secret_key(MASTER_KEY)

PUBLIC_URL = os.environ.get("CLANKERKEYS_PUBLIC_URL", "").rstrip("/")
ALLOWED_HOSTS = [
    h.strip() for h in os.environ.get("CLANKERKEYS_ALLOWED_HOSTS", "").split(",") if h.strip()
]
CSRF_TRUSTED_ORIGINS = []
if PUBLIC_URL:
    _u = urlsplit(PUBLIC_URL)
    ALLOWED_HOSTS.append(_u.hostname or "")
    CSRF_TRUSTED_ORIGINS.append(f"{_u.scheme}://{_u.netloc}")
    if _u.scheme == "https":
        SESSION_COOKIE_SECURE = True
        CSRF_COOKIE_SECURE = True
# For the container's health check and `docker exec` use.
ALLOWED_HOSTS += ["localhost", "127.0.0.1"]

if os.environ.get("CLANKERKEYS_TRUST_X_FORWARDED_PROTO", "1") == "1":
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

# Admin sign-in with GitHub. Only the listed GitHub usernames may sign in; they
# become superusers. Password sign-in is off while GitHub is set up, unless
# CLANKERKEYS_ALLOW_PASSWORD_LOGIN=1 (a break-glass for when GitHub is down).
GITHUB_CLIENT_ID = os.environ.get("CLANKERKEYS_GITHUB_CLIENT_ID", "").strip()
GITHUB_CLIENT_SECRET = os.environ.get("CLANKERKEYS_GITHUB_CLIENT_SECRET", "").strip()
ADMIN_GITHUB_USERS = [
    u.strip() for u in os.environ.get("CLANKERKEYS_ADMIN_GITHUB_USERS", "").split(",") if u.strip()
]
ALLOW_PASSWORD_LOGIN = os.environ.get("CLANKERKEYS_ALLOW_PASSWORD_LOGIN") == "1"

# The MCP endpoint and the OAuth server that guards it. Claude connects as an OAuth
# client (RFC 7591 registration, PKCE). Tokens can only be sent to these redirect URIs.
OAUTH_REDIRECT_URIS = [
    u.strip()
    for u in os.environ.get(
        "CLANKERKEYS_OAUTH_REDIRECT_URIS", "https://claude.ai/api/mcp/auth_callback"
    ).split(",")
    if u.strip()
]
OAUTH_ALLOW_LOOPBACK = os.environ.get("CLANKERKEYS_OAUTH_ALLOW_LOOPBACK") == "1"
OAUTH_CODE_SECONDS = 600
# A connector's pickup link works once, within this many seconds of the request.
PICKUP_SECONDS = 900
OAUTH_ACCESS_TOKEN_SECONDS = 3600
VERSION = os.environ.get("CLANKERKEYS_VERSION", "dev")

SESSION_IDLE_DAYS = int(os.environ.get("CLANKERKEYS_SESSION_IDLE_DAYS", "90"))
PENDING_SESSION_HOURS = 24
SIGNATURE_MAX_SKEW_SECONDS = 300

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "keyrings",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "keyrings.github_auth.AdminSignInPolicyMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "clankerkeys_server.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "clankerkeys_server.wsgi.application"

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": os.environ.get("CLANKERKEYS_DB_PATH", "/data/clankerkeys.sqlite3"),
        "OPTIONS": {
            "transaction_mode": "IMMEDIATE",
            "timeout": 10,
            "init_command": (
                "PRAGMA journal_mode=WAL;"
                "PRAGMA synchronous=NORMAL;"
                "PRAGMA busy_timeout=10000;"
                "PRAGMA foreign_keys=ON;"
            ),
        },
    }
}

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage"},
}

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# Request bodies are small JSON documents. Unwrap requests hold a few age stanzas.
DATA_UPLOAD_MAX_MEMORY_SIZE = 64 * 1024

X_FRAME_OPTIONS = "DENY"
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"plain": {"format": "%(asctime)s %(levelname)s %(name)s %(message)s"}},
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "plain"}},
    "root": {"handlers": ["console"], "level": "INFO"},
}
