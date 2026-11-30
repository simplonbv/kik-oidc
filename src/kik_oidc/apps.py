from django.apps import AppConfig


class KikOidcConfig(AppConfig):
    name = "kik_oidc"
    verbose_name = "Kik-OS OIDC support"

    def ready(self):
        # Authlib's Django integration only reads AUTHLIB_OAUTH_CLIENTS when a
        # client is created, so the name has to be registered explicitly.
        from kik_oidc import oauth

        oauth.register("oidc")
