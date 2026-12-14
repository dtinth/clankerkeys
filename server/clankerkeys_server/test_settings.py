"""Settings for the test suite: a throwaway master key and an in-memory database."""

import base64
import os

os.environ["CLANKERKEYS_MASTER_KEY"] = base64.b64encode(b"t" * 32).decode()
os.environ["CLANKERKEYS_DB_PATH"] = ":memory:"
os.environ["CLANKERKEYS_PUBLIC_URL"] = "https://keys.example.test"

from .settings import *  # noqa: E402, F403

ALLOWED_HOSTS = ["testserver", "keys.example.test"]
PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"},
}
