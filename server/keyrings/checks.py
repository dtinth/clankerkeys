from django.conf import settings
from django.core.checks import Error, register


@register()
def master_key_check(app_configs, **kwargs):
    if settings.MASTER_KEY is None:
        return [
            Error(
                "CLANKERKEYS_MASTER_KEY is not set.",
                hint="Generate one with `python manage.py generate_master_key` and keep it "
                "somewhere separate from the database backups.",
                id="clankerkeys.E001",
            )
        ]
    if not settings.PUBLIC_URL:
        return [
            Error(
                "CLANKERKEYS_PUBLIC_URL is not set.",
                hint="Set it to the URL people open the server at, e.g. https://keys.example.com",
                id="clankerkeys.E002",
            )
        ]
    return []
