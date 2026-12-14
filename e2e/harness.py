"""Harness for the end-to-end tests: runs the server's manage.py, fnox and the CLI, and
approves sessions on the real approval page.

Configured by environment variables (see e2e/README.md):

  CK_E2E_URL         server base URL, e.g. http://127.0.0.1:8000
  CK_E2E_MANAGE      command prefix that runs manage.py, e.g.
                     "docker exec -i clankerkeys python manage.py"
  CK_E2E_LOGS        command that prints the server's logs (optional)
  CK_E2E_BIN         directory with clankerkeys and age-plugin-clankerkeys
  CK_E2E_FNOX        path to the fnox binary
  CK_E2E_ARTIFACTS   directory for screenshots (default ./artifacts)
  CK_E2E_BROWSER     "1" to approve with a real browser (Playwright) and take
                     screenshots; otherwise the approval form is posted over HTTP
"""

import base64
import http.cookiejar
import json
import os
import re
import shlex
import subprocess
import urllib.parse
import urllib.request
from pathlib import Path

URL = os.environ.get("CK_E2E_URL", "http://127.0.0.1:8000").rstrip("/")
MANAGE = shlex.split(os.environ.get("CK_E2E_MANAGE", "python manage.py"))
LOGS = shlex.split(os.environ.get("CK_E2E_LOGS", ""))
BIN = Path(os.environ.get("CK_E2E_BIN", "bin")).resolve()
FNOX = os.environ.get("CK_E2E_FNOX", "fnox")
ARTIFACTS = Path(os.environ.get("CK_E2E_ARTIFACTS", "artifacts")).resolve()
USE_BROWSER = os.environ.get("CK_E2E_BROWSER") == "1"

ADMIN_USER = "e2e-admin"
ADMIN_PASSWORD = base64.urlsafe_b64encode(os.urandom(18)).decode()


def manage(*args: str, stdin: str | None = None) -> str:
    res = subprocess.run([*MANAGE, *args], input=stdin, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"manage.py {' '.join(args)} failed:\n{res.stdout}\n{res.stderr}")
    return res.stdout


def django_shell(code: str) -> str:
    return manage("shell", "--no-imports", "-c", code)


def server_logs() -> str:
    if not LOGS:
        return ""
    res = subprocess.run(LOGS, capture_output=True, text=True)
    return res.stdout + res.stderr


def audit_events() -> list[dict]:
    out = django_shell(
        "import json\n"
        "from keyrings.models import AuditEvent\n"
        "print(json.dumps(list(AuditEvent.objects.order_by('id').values("
        "'kind', 'allowed', 'outcome', 'client_name', 'keyring_name', 'session_ref'))))"
    )
    return json.loads(out.strip().splitlines()[-1])


def database_dump() -> str:
    return django_shell(
        "from django.db import connection\n"
        "connection.ensure_connection()\n"
        "print('\\n'.join(connection.connection.iterdump()))"
    )


def create_admin() -> None:
    django_shell(
        "from django.contrib.auth.models import User\n"
        f"User.objects.filter(username={ADMIN_USER!r}).delete()\n"
        f"User.objects.create_superuser({ADMIN_USER!r}, password={ADMIN_PASSWORD!r})"
    )


class Run:
    """A finished subprocess, with its output kept for assertions and failure messages."""

    def __init__(self, res: subprocess.CompletedProcess):
        self.code, self.out, self.raw_err = res.returncode, res.stdout, res.stderr
        # fnox wraps long errors in a box; join it back into one line for matching.
        self.err = " ".join(res.stderr.replace("│", " ").split())

    def __repr__(self):
        return f"<exit {self.code}\nstdout:\n{self.out}\nstderr:\n{self.raw_err}>"


class Workspace:
    """A project directory with fnox.toml, plus its own HOME and session directory."""

    def __init__(self, root: Path, credential: str):
        self.root = root
        self.project = root / "project"
        self.project.mkdir(parents=True)
        (root / "home").mkdir()
        self.env = {
            "PATH": f"{BIN}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(root / "home"),
            "FNOX_DATA_DIR": str(root / "fnox-data"),
            "CLANKERKEYS_SESSION_DIR": str(root / "sessions"),
            "CLANKERKEYS_CLIENT_CREDENTIAL": credential,
            "NO_PROXY": "127.0.0.1,localhost",
            "no_proxy": "127.0.0.1,localhost",
        }

    def run(self, *args: str, env: dict | None = None, unset=(), stdin=None) -> Run:
        e = {**self.env, **(env or {})}
        for name in unset:
            e.pop(name, None)
        res = subprocess.run(list(args), cwd=self.project, env=e, input=stdin,
                             capture_output=True, text=True, timeout=120)
        return Run(res)

    def fnox(self, *args: str, **kw) -> Run:
        return self.run(FNOX, *args, **kw)

    def ck(self, *args: str, **kw) -> Run:
        return self.run(str(BIN / "clankerkeys"), *args, **kw)

    def session_files(self) -> list[Path]:
        return sorted((self.root / "sessions").glob("*.json"))

    def secret_value(self, name: str) -> str:
        import tomllib

        return tomllib.loads((self.project / "fnox.toml").read_text())["secrets"][name]["value"]


def parse_request_output(text: str) -> tuple[str, str]:
    url = re.search(r"Approve at: (\S+)", text)
    code = re.search(r"Verification code: (\S+)", text)
    assert url and code, text
    return url.group(1), code.group(1)


class HttpApprover:
    """Logs in to the admin and posts the approval form, like a browser would."""

    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        handler = urllib.request.ProxyHandler({})  # talk to the server directly
        self.opener = urllib.request.build_opener(
            handler, urllib.request.HTTPCookieProcessor(self.jar))
        self._login()

    def _csrf(self) -> str:
        return next(c.value for c in self.jar if c.name == "csrftoken")

    def _post(self, url: str, fields: dict) -> str:
        data = urllib.parse.urlencode({**fields, "csrfmiddlewaretoken": self._csrf()}).encode()
        req = urllib.request.Request(url, data=data, headers={"Referer": url})
        with self.opener.open(req) as res:
            return res.read().decode()

    def _login(self):
        self.opener.open(f"{URL}/admin/login/").read()
        page = self._post(f"{URL}/admin/login/", {"username": ADMIN_USER,
                                                  "password": ADMIN_PASSWORD, "next": "/admin/"})
        assert "Log out" in page or "logout" in page, "admin login failed"

    def decide(self, approve_url: str, code: str, action: str, shot: str | None = None) -> str:
        page = self.opener.open(approve_url).read().decode()
        assert code in page, "verification code missing from the approval page"
        return self._post(approve_url, {"action": action})

    def screenshot(self, url: str, name: str) -> None:
        pass

    def close(self):
        pass


class BrowserApprover:
    """Approves with a real Chromium and saves screenshots as evidence."""

    def __init__(self):
        from playwright.sync_api import sync_playwright

        self.pw = sync_playwright().start()
        self.browser = self.pw.chromium.launch()
        self.page = self.browser.new_page(viewport={"width": 900, "height": 760})
        ARTIFACTS.mkdir(parents=True, exist_ok=True)
        self.page.goto(f"{URL}/admin/login/")
        self.page.fill("#id_username", ADMIN_USER)
        self.page.fill("#id_password", ADMIN_PASSWORD)
        self.page.click("input[type=submit]")
        self.page.wait_for_url(re.compile(r".*/admin/$"))

    def decide(self, approve_url: str, code: str, action: str, shot: str | None = None) -> str:
        self.page.goto(approve_url)
        shown = self.page.get_by_test_id("verification-code").inner_text()
        assert shown == code, f"page shows {shown}, CLI showed {code}"
        if shot:
            self.page.screenshot(path=str(ARTIFACTS / f"{shot}-before.png"), full_page=True)
        self.page.click(f"button[value={action}]")
        self.page.wait_for_load_state()
        if shot:
            self.page.screenshot(path=str(ARTIFACTS / f"{shot}-after.png"), full_page=True)
        return self.page.content()

    def screenshot(self, url: str, name: str) -> None:
        self.page.goto(url)
        self.page.screenshot(path=str(ARTIFACTS / f"{name}.png"), full_page=True)

    def close(self):
        self.browser.close()
        self.pw.stop()


def make_approver():
    return BrowserApprover() if USE_BROWSER else HttpApprover()


# --- age, to find the file key of a value from the personal identity -----------------

def file_key_from_personal(value_b64: str, personal_secret: str) -> bytes:
    """Unwrap a fnox value's file key with the personal X25519 key (test-only check)."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
        X25519PublicKey,
    )
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    def unb64(s: str) -> bytes:
        return base64.b64decode(s + "=" * (-len(s) % 4))

    raw = base64.b64decode(value_b64)
    header = raw.split(b"\n---")[0].decode().split("\n")[1:]
    scalar = _bech32_data(personal_secret)
    priv = X25519PrivateKey.from_private_bytes(scalar)
    ours = priv.public_key().public_bytes(serialization.Encoding.Raw,
                                          serialization.PublicFormat.Raw)
    i = 0
    while i < len(header):
        parts = header[i].split(" ")
        body, i = [], i + 1
        while True:
            body.append(header[i])
            i += 1
            if len(body[-1]) < 64:
                break
        if parts[1] != "X25519":
            continue
        share = unb64(parts[2])
        shared = priv.exchange(X25519PublicKey.from_public_bytes(share))
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=share + ours,
                   info=b"age-encryption.org/v1/X25519").derive(shared)
        try:
            return ChaCha20Poly1305(key).decrypt(bytes(12), unb64("".join(body)), None)
        except Exception:  # noqa: BLE001 - another recipient's stanza
            continue
    raise AssertionError("no stanza for the personal key")


def _bech32_data(text: str) -> bytes:
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    s = text.strip().lower()
    data = [charset.find(c) for c in s[s.rfind("1") + 1:]][:-6]
    acc = bits = 0
    out = bytearray()
    for v in data:
        acc, bits = (acc << 5) | v, bits + 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    return bytes(out)
