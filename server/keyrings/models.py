import hashlib
import secrets
import uuid

from django.conf import settings
from django.core.validators import RegexValidator
from django.db import models
from django.utils import timezone

from . import agecrypto

keyring_name_validator = RegexValidator(
    r"^[a-z0-9][a-z0-9_-]{0,62}$",
    "Use lower-case letters, digits, '-' and '_' (up to 63 characters).",
)

CLIENT_CREDENTIAL_PREFIX = "ckc_"
SESSION_TOKEN_PREFIX = "cks_"  # noqa: S105 (a prefix, not a secret)


def hash_secret(text: str) -> str:
    """Credentials and tokens are 256-bit random values, so plain SHA-256 is enough."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class Keyring(models.Model):
    name = models.CharField(max_length=63, unique=True, validators=[keyring_name_validator])
    description = models.TextField(blank=True)
    recipient = models.CharField(
        max_length=100,
        unique=True,
        editable=False,
        help_text="Public age recipient. Encrypt secrets to this.",
    )
    sealed_private_key = models.TextField(editable=False)
    created_at = models.DateTimeField(default=timezone.now, editable=False)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name

    def generate_key(self):
        recipient, scalar = agecrypto.generate_identity()
        self.set_key(recipient, scalar)

    def set_key(self, recipient, scalar):
        self.recipient = recipient
        self.sealed_private_key = agecrypto.seal_scalar(settings.MASTER_KEY, recipient, scalar)

    def open_private_key(self):
        return agecrypto.open_scalar(settings.MASTER_KEY, self.recipient, self.sealed_private_key)


class Client(models.Model):
    """One per agent environment, e.g. one Claude Code cloud environment.

    Its credential is sent as `Authorization: Bearer ckc_...`, usually added by the
    environment's network proxy. A client credential alone can only ask for access.
    """

    name = models.CharField(max_length=100, unique=True)
    description = models.TextField(blank=True)
    credential_hash = models.CharField(max_length=64, unique=True, editable=False)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(default=timezone.now, editable=False)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name

    def issue_credential(self) -> str:
        """Set a new credential and return it. Only its hash is stored."""
        credential = CLIENT_CREDENTIAL_PREFIX + secrets.token_urlsafe(32)
        self.credential_hash = hash_secret(credential)
        return credential


class Session(models.Model):
    """Access for one agent session to one keyring, approved by a person."""

    class Status(models.TextChoices):
        PENDING = "pending"
        APPROVED = "approved"
        DENIED = "denied"
        REVOKED = "revoked"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    client = models.ForeignKey(Client, on_delete=models.CASCADE, related_name="sessions")
    keyring = models.ForeignKey(Keyring, on_delete=models.CASCADE, related_name="sessions")
    public_key = models.BinaryField(max_length=32, editable=False)
    token_hash = models.CharField(max_length=64, unique=True, editable=False)
    reason = models.TextField()
    label = models.CharField(max_length=200, blank=True, help_text="Host name the CLI sent.")
    remote_addr = models.CharField(max_length=200, blank=True)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PENDING)
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    decided_at = models.DateTimeField(null=True, blank=True)
    decided_by = models.CharField(max_length=150, blank=True)
    last_used_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["status", "last_used_at"])]
        permissions = [("approve_session", "Can approve or deny session access requests")]

    def __str__(self):
        return f"{self.client} → {self.keyring} ({self.short_id})"

    @property
    def short_id(self) -> str:
        return str(self.id)[:8]

    @property
    def verification_code(self) -> str:
        from .signing import verification_code

        return verification_code(bytes(self.public_key))

    def issue_token(self) -> str:
        token = SESSION_TOKEN_PREFIX + secrets.token_urlsafe(32)
        self.token_hash = hash_secret(token)
        return token

    def is_stale(self, now=None) -> bool:
        now = now or timezone.now()
        if self.status == self.Status.PENDING:
            limit = timezone.timedelta(hours=settings.PENDING_SESSION_HOURS)
            return self.created_at < now - limit
        return self.last_used_at < now - timezone.timedelta(days=settings.SESSION_IDLE_DAYS)


class AuditEvent(models.Model):
    """What happened, never a key. Names are copied so the log survives deletions."""

    class Kind(models.TextChoices):
        SESSION_REQUESTED = "session_requested"
        SESSION_APPROVED = "session_approved"
        SESSION_DENIED = "session_denied"
        SESSION_REVOKED = "session_revoked"
        SESSION_EXPIRED = "session_expired"
        UNWRAP = "unwrap"
        SIGNED_IN = "signed_in"
        SIGN_IN_REFUSED = "sign_in_refused"

    created_at = models.DateTimeField(default=timezone.now, db_index=True)
    kind = models.CharField(max_length=32, choices=Kind.choices)
    allowed = models.BooleanField()
    outcome = models.CharField(max_length=64, help_text="ok, or the error code returned.")
    client_name = models.CharField(max_length=100, blank=True)
    keyring_name = models.CharField(max_length=63, blank=True)
    session_ref = models.CharField(max_length=36, blank=True)
    actor = models.CharField(max_length=150, blank=True, help_text="Admin user, if any.")
    remote_addr = models.CharField(max_length=200, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.created_at:%Y-%m-%d %H:%M:%S} {self.kind} {self.outcome}"


class GitHubAccount(models.Model):
    """Links an admin user to a GitHub account, by GitHub's numeric id."""

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="github_account"
    )
    github_id = models.BigIntegerField(unique=True)
    login = models.CharField(max_length=100, help_text="GitHub username at the last sign-in.")
    last_signed_in_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "GitHub account"

    def __str__(self):
        return self.login
