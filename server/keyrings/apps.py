from django.apps import AppConfig


class KeyringsConfig(AppConfig):
    name = "keyrings"
    verbose_name = "clankerkeys"

    def ready(self):
        from . import checks  # noqa: F401
