import pytest
from django.contrib.auth.models import Permission, User

from keyrings.models import Client, Keyring

from .helpers import AgentSession, ClaudeConnector


@pytest.fixture
def keyring_alpha(db):
    k = Keyring(name="alpha")
    k.generate_key()
    k.save()
    return k


@pytest.fixture
def keyring_beta(db):
    k = Keyring(name="beta")
    k.generate_key()
    k.save()
    return k


@pytest.fixture
def credential(db):
    c = Client(name="cloud-env")
    cred = c.issue_credential()
    c.save()
    return cred


@pytest.fixture
def agent(client, credential):
    return AgentSession(client, credential)


@pytest.fixture
def approver(db):
    user = User.objects.create_user("approver", password="pw-for-tests-only")
    user.user_permissions.add(Permission.objects.get(codename="approve_session"))
    return user


@pytest.fixture
def approve(client, approver):
    """Approve or deny a session through the real approval page."""

    def decide(session_id, action="approve"):
        from django.test import Client as HttpClient

        browser = HttpClient(enforce_csrf_checks=True)
        browser.force_login(approver)
        page = browser.get(f"/approve/{session_id}/")
        assert page.status_code == 200
        if "csrftoken" not in page.cookies:
            # No form on the page (already decided or expired): post anyway, as a
            # hand-made request would, and expect nothing to change.
            browser = HttpClient()
            browser.force_login(approver)
            browser.post(f"/approve/{session_id}/", {"action": action})
            return browser.get(f"/approve/{session_id}/")
        token = page.cookies["csrftoken"].value
        res = browser.post(
            f"/approve/{session_id}/", {"action": action, "csrfmiddlewaretoken": token}
        )
        assert res.status_code == 302
        return browser.get(f"/approve/{session_id}/")

    return decide


@pytest.fixture
def browser(approver):
    """The approver's signed-in browser, with CSRF checks on."""
    from django.test import Client as HttpClient

    b = HttpClient(enforce_csrf_checks=True)
    b.force_login(approver)
    return b


@pytest.fixture
def claude(browser):
    """Claude, connected as a connector that the approver allowed."""
    from django.test import Client as HttpClient

    return ClaudeConnector(HttpClient()).connect(browser)
