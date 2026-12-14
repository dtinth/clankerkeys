from django.core.management.base import BaseCommand, CommandError

from keyrings.models import Client


class Command(BaseCommand):
    help = "Create a client and print its credential (shown only once)."

    def add_arguments(self, parser):
        parser.add_argument("name")
        parser.add_argument("--description", default="")

    def handle(self, *args, name, description, **options):
        if Client.objects.filter(name=name).exists():
            raise CommandError(f"client {name!r} already exists")
        client = Client(name=name, description=description)
        credential = client.issue_credential()
        client.save()
        self.stdout.write(credential)
