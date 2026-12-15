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
PICKUP_CODE_PREFIX = "ckp_"
OAUTH_CLIENT_ID_PREFIX = "ckoc_"
OAUTH_CODE_PREFIX = "ckac_"
OAUTH_ACCESS_TOKEN_PREFIX = "ckat_"  # noqa: S105 (a prefix, not a secret)
OAUTH_REFRESH_TOKEN_PREFIX = "ckrt_"  # noqa: S105 (a prefix, not a secret)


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


class OAuthClient(models.Model):
    """An OAuth client that registered itself (RFC 7591), such as Claude's connector.

    Registering gives nothing: a person still has to sign in and allow the connector,
    and only redirect URIs on the allowlist (`oauth.redirect_uri_allowed`) are accepted.
    """

    client_id = models.CharField(max_length=64, unique=True, editable=False)
    client_name = models.CharField(max_length=200, blank=True)
    redirect_uris = models.JSONField(default=list)
    remote_addr = models.CharField(max_length=200, blank=True)
    created_at = models.DateTimeField(default=timezone.now, editable=False)

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "OAuth client"

    def __str__(self):
        return self.client_name or self.client_id

    @classmethod
    def new_client_id(cls) -> str:
        return OAUTH_CLIENT_ID_PREFIX + secrets.token_urlsafe(16)


class Connector(models.Model):
    """A person allowed an OAuth client (such as Claude) to ask for keyring access.

    Like a Client, a connector can only ask for access: each request still needs
    approval on its own page. Deactivating it stops its tokens and its sessions.
    """

    oauth_client = models.ForeignKey(
        OAuthClient, on_delete=models.CASCADE, related_name="connectors"
    )
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="connectors"
    )
    scope = models.CharField(max_length=200)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    last_used_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return self.name

    @property
    def name(self) -> str:
        """How the connector shows up on approval pages and in the audit log."""
        return f"connector {self.pk}: {self.oauth_client}"[:100]


class OAuthCode(models.Model):
    """A one-time authorization code, waiting to be exchanged for tokens."""

    code_hash = models.CharField(max_length=64, unique=True, editable=False)
    oauth_client = models.ForeignKey(OAuthClient, on_delete=models.CASCADE)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    redirect_uri = models.TextField()
    code_challenge = models.CharField(max_length=128)
    scope = models.CharField(max_length=200)
    expires_at = models.DateTimeField()

    def __str__(self):
        return f"code for {self.oauth_client} ({self.expires_at:%Y-%m-%d %H:%M})"

    def issue_code(self) -> str:
        code = OAUTH_CODE_PREFIX + secrets.token_urlsafe(32)
        self.code_hash = hash_secret(code)
        return code


class OAuthToken(models.Model):
    """An access or refresh token of a connector. Only its hash is stored."""

    class Kind(models.TextChoices):
        ACCESS = "access"
        REFRESH = "refresh"

    connector = models.ForeignKey(Connector, on_delete=models.CASCADE, related_name="tokens")
    kind = models.CharField(max_length=16, choices=Kind.choices)
    token_hash = models.CharField(max_length=64, unique=True, editable=False)
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    expires_at = models.DateTimeField()

    def __str__(self):
        return f"{self.kind} token of {self.connector}"

    def issue_token(self) -> str:
        prefix = (
            OAUTH_ACCESS_TOKEN_PREFIX
            if self.kind == self.Kind.ACCESS
            else OAUTH_REFRESH_TOKEN_PREFIX
        )
        token = prefix + secrets.token_urlsafe(32)
        self.token_hash = hash_secret(token)
        return token


class Session(models.Model):
    """Access for one agent session to one keyring, approved by a person.

    It is requested either by a Client (the CLI, with a client credential) or by a
    Connector (an MCP tool call). A connector's request has no key yet: the CLI binds
    its key with the one-time pickup code, and only then can the request be approved.
    """

    class Status(models.TextChoices):
        PENDING = "pending"
        APPROVED = "approved"
        DENIED = "denied"
        REVOKED = "revoked"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    client = models.ForeignKey(
        Client, on_delete=models.CASCADE, related_name="sessions", null=True, blank=True
    )
    connector = models.ForeignKey(
        Connector, on_delete=models.CASCADE, related_name="sessions", null=True, blank=True
    )
    keyring = models.ForeignKey(Keyring, on_delete=models.CASCADE, related_name="sessions")
    # Empty until a connector's request is picked up by the CLI.
    public_key = models.BinaryField(max_length=32, editable=False, null=True)
    token_hash = models.CharField(  # noqa: DJ001 (unique, so NULL until set)
        max_length=64, unique=True, editable=False, null=True
    )
    pickup_hash = models.CharField(  # noqa: DJ001 (unique, so NULL until set)
        max_length=64, unique=True, editable=False, null=True
    )
    picked_up_at = models.DateTimeField(null=True, blank=True)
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
        constraints = [
            models.CheckConstraint(
                condition=(
                    models.Q(client__isnull=False, connector__isnull=True)
                    | models.Q(client__isnull=True, connector__isnull=False)
                ),
                name="session_has_one_requester",
            ),
            models.CheckConstraint(
                condition=models.Q(connector__isnull=False) | models.Q(public_key__isnull=False),
                name="client_session_has_a_key",
            ),
        ]

    def __str__(self):
        return f"{self.requester_name} → {self.keyring} ({self.short_id})"

    @property
    def requester_name(self) -> str:
        return self.client.name if self.client_id else self.connector.name

    @property
    def awaiting_pickup(self) -> bool:
        return self.public_key is None

    @property
    def short_id(self) -> str:
        return str(self.id)[:8]

    @property
    def verification_code(self) -> str:
        from .signing import verification_code

        if self.public_key is None:
            return ""
        return verification_code(bytes(self.public_key))

    def issue_token(self) -> str:
        token = SESSION_TOKEN_PREFIX + secrets.token_urlsafe(32)
        self.token_hash = hash_secret(token)
        return token

    def issue_pickup_code(self) -> str:
        code = PICKUP_CODE_PREFIX + secrets.token_urlsafe(32)
        self.pickup_hash = hash_secret(code)
        return code

    def pickup_expires_at(self):
        return self.created_at + timezone.timedelta(seconds=settings.PICKUP_SECONDS)

    def pickup_expired(self, now=None) -> bool:
        """A connector's request that nobody picked up in time can never be approved."""
        now = now or timezone.now()
        return self.awaiting_pickup and self.pickup_expires_at() < now

    def is_stale(self, now=None) -> bool:
        now = now or timezone.now()
        if self.connector_id and self.pickup_expired(now):
            return True
        if self.status == self.Status.PENDING:
            limit = timezone.timedelta(hours=settings.PENDING_SESSION_HOURS)
            return self.created_at < now - limit
        return self.last_used_at < now - timezone.timedelta(days=settings.SESSION_IDLE_DAYS)


class AuditEvent(models.Model):
    """What happened, never a key. Names are copied so the log survives deletions."""

    class Kind(models.TextChoices):
        SESSION_REQUESTED = "session_requested"
        SESSION_PICKED_UP = "session_picked_up"
        SESSION_APPROVED = "session_approved"
        SESSION_DENIED = "session_denied"
        SESSION_REVOKED = "session_revoked"
        SESSION_EXPIRED = "session_expired"
        UNWRAP = "unwrap"
        SIGNED_IN = "signed_in"
        SIGN_IN_REFUSED = "sign_in_refused"
        CONNECTOR_AUTHORIZED = "connector_authorized"
        CONNECTOR_REFUSED = "connector_refused"
        CONNECTOR_DEACTIVATED = "connector_deactivated"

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
