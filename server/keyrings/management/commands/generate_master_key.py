from django.core.management.base import BaseCommand

from keyrings.masterkey import generate_master_key_text


class Command(BaseCommand):
    help = "Print a new random value for CLANKERKEYS_MASTER_KEY."
    requires_system_checks = []

    def handle(self, *args, **options):
        self.stdout.write(generate_master_key_text())
