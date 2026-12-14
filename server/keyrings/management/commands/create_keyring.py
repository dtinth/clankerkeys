from django.core.management.base import BaseCommand, CommandError

from keyrings.models import Keyring


class Command(BaseCommand):
    help = "Create a keyring with a new X25519 key and print its age recipient."

    def add_arguments(self, parser):
        parser.add_argument("name")
        parser.add_argument("--description", default="")

    def handle(self, *args, name, description, **options):
        if Keyring.objects.filter(name=name).exists():
            raise CommandError(f"keyring {name!r} already exists")
        keyring = Keyring(name=name, description=description)
        keyring.full_clean(exclude=["recipient", "sealed_private_key"])
        keyring.generate_key()
        keyring.save()
        self.stdout.write(keyring.recipient)
