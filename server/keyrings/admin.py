from django.contrib import admin, messages
from django.urls import reverse
from django.utils import timezone
from django.utils.html import format_html

from .api import audit
from .models import AuditEvent, Client, GitHubAccount, Keyring, Session


@admin.register(Keyring)
class KeyringAdmin(admin.ModelAdmin):
    list_display = ["name", "recipient", "created_at"]
    search_fields = ["name", "recipient"]
    fields = ["name", "description", "recipient", "created_at"]
    readonly_fields = ["recipient", "created_at"]

    def get_readonly_fields(self, request, obj=None):
        # The name is part of every identity file; renaming would break them.
        return self.readonly_fields + (["name"] if obj else [])

    def save_model(self, request, obj, form, change):
        if not change:
            obj.generate_key()
        super().save_model(request, obj, form, change)
        if not change:
            messages.success(
                request,
                f"Keyring {obj.name} created. Encrypt secrets to its recipient: {obj.recipient}",
            )


@admin.register(Client)
class ClientAdmin(admin.ModelAdmin):
    list_display = ["name", "is_active", "created_at"]
    fields = ["name", "description", "is_active", "created_at"]
    readonly_fields = ["created_at"]
    actions = ["rotate_credential"]

    def save_model(self, request, obj, form, change):
        credential = None if change else obj.issue_credential()
        super().save_model(request, obj, form, change)
        if credential:
            self._show_credential(request, obj, credential)

    def _show_credential(self, request, obj, credential):
        messages.warning(
            request,
            format_html(
                "Credential for client <b>{}</b>, shown only once. Set the environment's "
                "network secret to send this header to this server: "
                "<code>Authorization: Bearer {}</code>",
                obj.name,
                credential,
            ),
        )

    @admin.action(description="Issue a new credential (the old one stops working)")
    def rotate_credential(self, request, queryset):
        for client in queryset:
            credential = client.issue_credential()
            client.save(update_fields=["credential_hash"])
            self._show_credential(request, client, credential)


@admin.register(Session)
class SessionAdmin(admin.ModelAdmin):
    list_display = [
        "short_id",
        "client",
        "keyring",
        "status",
        "created_at",
        "last_used_at",
        "approval_link",
    ]
    list_filter = ["status", "keyring", "client"]
    search_fields = ["id", "reason", "label"]
    fields = [
        "id",
        "client",
        "keyring",
        "status",
        "verification_code",
        "reason",
        "label",
        "remote_addr",
        "created_at",
        "decided_at",
        "decided_by",
        "last_used_at",
    ]
    readonly_fields = fields
    actions = ["revoke"]

    def has_add_permission(self, request):
        return False  # sessions are made by the CLI

    def has_change_permission(self, request, obj=None):
        return False  # change status with the approval page or the revoke action

    @admin.display(description="Approval page")
    def approval_link(self, obj):
        return format_html('<a href="{}">open</a>', reverse("approve", args=[obj.id]))

    @admin.action(description="Revoke selected sessions")
    def revoke(self, request, queryset):
        count = 0
        for session in queryset.select_related("client", "keyring").exclude(
            status=Session.Status.REVOKED
        ):
            session.status = Session.Status.REVOKED
            session.decided_at = timezone.now()
            session.decided_by = request.user.get_username()
            session.save(update_fields=["status", "decided_at", "decided_by"])
            audit(
                AuditEvent.Kind.SESSION_REVOKED,
                allowed=False,
                outcome="revoked",
                request=request,
                session=session,
                actor=session.decided_by,
            )
            count += 1
        messages.success(request, f"Revoked {count} session(s).")


@admin.register(AuditEvent)
class AuditEventAdmin(admin.ModelAdmin):
    list_display = [
        "created_at",
        "kind",
        "allowed",
        "outcome",
        "client_name",
        "keyring_name",
        "session_ref",
        "actor",
        "remote_addr",
    ]
    list_filter = ["kind", "allowed", "outcome", "keyring_name", "client_name"]
    search_fields = ["session_ref", "client_name", "keyring_name"]
    date_hierarchy = "created_at"

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(GitHubAccount)
class GitHubAccountAdmin(admin.ModelAdmin):
    """Who has signed in with GitHub. Access is set by CLANKERKEYS_ADMIN_GITHUB_USERS."""

    list_display = ["login", "github_id", "user", "last_signed_in_at"]
    readonly_fields = ["user", "github_id", "login", "last_signed_in_at"]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
