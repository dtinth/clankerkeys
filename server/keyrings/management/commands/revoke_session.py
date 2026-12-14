from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from keyrings.api import audit
from keyrings.models import AuditEvent, Session


class Command(BaseCommand):
    help = "Revoke a session by its id (or the first 8 characters of it)."

    def add_arguments(self, parser):
        parser.add_argument("session_id")

    def handle(self, *args, session_id, **options):
        matches = list(
            Session.objects.select_related("client", "keyring").filter(id__startswith=session_id)
        )
        if len(matches) != 1:
            raise CommandError(f"{len(matches)} sessions match {session_id!r}")
        session = matches[0]
        session.status = Session.Status.REVOKED
        session.decided_at = timezone.now()
        session.decided_by = "manage.py"
        session.save(update_fields=["status", "decided_at", "decided_by"])
        audit(
            AuditEvent.Kind.SESSION_REVOKED,
            allowed=False,
            outcome="revoked",
            session=session,
            actor="manage.py",
        )
        self.stdout.write(f"revoked {session.id}")
