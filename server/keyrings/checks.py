from django.conf import settings
from django.core.checks import Error, Warning, register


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


@register()
def github_sign_in_check(app_configs, **kwargs):
    has_id, has_secret = bool(settings.GITHUB_CLIENT_ID), bool(settings.GITHUB_CLIENT_SECRET)
    if has_id != has_secret:
        return [
            Error(
                "Set both CLANKERKEYS_GITHUB_CLIENT_ID and CLANKERKEYS_GITHUB_CLIENT_SECRET, "
                "or neither.",
                id="clankerkeys.E003",
            )
        ]
    if has_id and not settings.ADMIN_GITHUB_USERS:
        return [
            Warning(
                "GitHub sign-in is set up but CLANKERKEYS_ADMIN_GITHUB_USERS is empty, "
                "so nobody can sign in with GitHub.",
                id="clankerkeys.W001",
            )
        ]
    return []
