"""Admin sign-in with GitHub: only listed usernames get in, and they become superusers."""

from urllib.parse import parse_qs, urlsplit

import pytest
from django.contrib.auth.models import User

from keyrings import github_auth
from keyrings.models import AuditEvent, GitHubAccount


@pytest.fixture
def github(db, settings, monkeypatch):
    """GitHub sign-in turned on, with GitHub's two endpoints faked."""
    settings.GITHUB_CLIENT_ID = "test-client-id"
    settings.GITHUB_CLIENT_SECRET = "test-client-secret"
    settings.ADMIN_GITHUB_USERS = ["dtinth"]
    settings.ALLOW_PASSWORD_LOGIN = False
    fake = {"user": {"id": 193136, "login": "dtinth"}, "codes": []}

    def exchange_code(code):
        fake["codes"].append(code)
        if code != "good-code":
            raise github_auth.GitHubError("bad code")
        return "gho_fake_token"

    def fetch_user(token):
        assert token == "gho_fake_token"
        return dict(fake["user"])

    monkeypatch.setattr(github_auth, "exchange_code", exchange_code)
    monkeypatch.setattr(github_auth, "fetch_user", fetch_user)
    return fake


def sign_in(client, *, next_url=None, code="good-code", state=None):
    start = client.get("/accounts/github/login/", {"next": next_url} if next_url else {})
    assert start.status_code == 302
    url = urlsplit(start["Location"])
    assert f"{url.scheme}://{url.netloc}{url.path}" == github_auth.AUTHORIZE_URL
    query = parse_qs(url.query)
    assert query["redirect_uri"] == ["https://keys.example.test/accounts/github/login/callback/"]
    assert query["client_id"] == ["test-client-id"]
    return client.get(
        "/accounts/github/login/callback/",
        {"code": code, "state": state if state is not None else query["state"][0]},
    )


def test_listed_github_user_signs_in_as_superuser(client, github):
    res = sign_in(client, next_url="/approve/")
    assert res.status_code == 302
    assert res["Location"] == "/approve/"
    user = User.objects.get(github_account__github_id=193136)
    assert user.is_superuser and user.is_staff and not user.has_usable_password()
    assert client.get("/approve/").status_code == 200
    assert client.get("/admin/").status_code == 200
    event = AuditEvent.objects.get(kind="signed_in")
    assert event.allowed and event.actor == "github:dtinth"


def test_unlisted_github_user_is_refused(client, github):
    github["user"] = {"id": 999, "login": "someone-else"}
    res = sign_in(client)
    assert res.status_code == 403
    assert b"someone-else isn" in res.content
    assert not User.objects.exists()
    assert client.get("/approve/").status_code == 302  # back to sign-in
    event = AuditEvent.objects.get(kind="sign_in_refused")
    assert not event.allowed and event.actor == "github:someone-else"


def test_username_match_ignores_case(client, github):
    github["user"] = {"id": 193136, "login": "DTinth"}
    assert sign_in(client).status_code == 302


def test_same_github_id_keeps_the_same_user_after_a_rename(client, github, settings):
    sign_in(client)
    client.logout()
    settings.ADMIN_GITHUB_USERS = ["dtinth-renamed"]
    github["user"] = {"id": 193136, "login": "dtinth-renamed"}
    sign_in(client)
    assert User.objects.count() == 1
    assert GitHubAccount.objects.get().login == "dtinth-renamed"


def test_wrong_state_is_refused(client, github):
    res = sign_in(client, state="not-the-state")
    assert res.status_code == 400
    assert github["codes"] == []  # the code was never used
    assert not User.objects.exists()


def test_bad_code_is_refused(client, github):
    res = sign_in(client, code="stolen-code")
    assert res.status_code == 502
    assert not User.objects.exists()


def test_callback_without_starting_is_refused(client, github):
    res = client.get("/accounts/github/login/callback/", {"code": "good-code", "state": "x"})
    assert res.status_code == 400


def test_next_cannot_leave_the_site(client, github):
    res = sign_in(client, next_url="https://evil.example/")
    assert res.status_code == 302
    assert res["Location"] == "/admin/"


def test_removed_user_is_signed_out_on_next_request(client, github, settings):
    sign_in(client)
    assert client.get("/admin/").status_code == 200
    settings.ADMIN_GITHUB_USERS = []
    assert client.get("/admin/").status_code == 302
    assert "_auth_user_id" not in client.session


def test_password_sign_in_is_off_while_github_is_set_up(client, github):
    User.objects.create_superuser("root", password="pw-for-tests-only")
    page = client.get("/admin/login/")
    assert b"Sign in with GitHub" in page.content
    assert b'name="password"' not in page.content
    res = client.post("/admin/login/", {"username": "root", "password": "pw-for-tests-only"})
    assert res.status_code == 403
    assert "_auth_user_id" not in client.session


def test_password_user_is_signed_out_once_github_is_set_up(client, github):
    root = User.objects.create_superuser("root", password="pw-for-tests-only")
    client.force_login(root)
    assert client.get("/admin/").status_code == 302


def test_password_sign_in_can_be_kept_as_a_fallback(client, github, settings):
    settings.ALLOW_PASSWORD_LOGIN = True
    User.objects.create_superuser("root", password="pw-for-tests-only")
    page = client.get("/admin/login/")
    assert b"Sign in with GitHub" in page.content and b'name="password"' in page.content
    res = client.post("/admin/login/", {"username": "root", "password": "pw-for-tests-only"})
    assert res.status_code == 302
    assert client.get("/admin/").status_code == 200


def test_without_github_password_sign_in_works(client, db):
    User.objects.create_superuser("root", password="pw-for-tests-only")
    page = client.get("/admin/login/")
    assert b"Sign in with GitHub" not in page.content
    assert client.get("/accounts/github/login/").status_code == 404
    res = client.post("/admin/login/", {"username": "root", "password": "pw-for-tests-only"})
    assert res.status_code == 302
    assert client.get("/admin/").status_code == 200


def test_system_checks(settings):
    from keyrings.checks import github_sign_in_check

    settings.GITHUB_CLIENT_ID, settings.GITHUB_CLIENT_SECRET = "id", ""
    assert [m.id for m in github_sign_in_check(None)] == ["clankerkeys.E003"]
    settings.GITHUB_CLIENT_SECRET, settings.ADMIN_GITHUB_USERS = "secret", []
    assert [m.id for m in github_sign_in_check(None)] == ["clankerkeys.W001"]
    settings.ADMIN_GITHUB_USERS = ["dtinth"]
    assert github_sign_in_check(None) == []
