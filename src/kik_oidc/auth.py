from django.core.exceptions import ObjectDoesNotExistError
from mozilla_django_oidc.auth import OIDCAuthenticationBackend
from kik_oidc.models import SsoProfile


class SsoAuthenticationBackend(OIDCAuthenticationBackend):
    def get_username(self, claims: dict[str, str]) -> str:
        return claims.get("preferred_username", super().get_username(claims))

    def create_user(self, claims: dict[str, str]):
        # Available claims:
        # aud - audience
        # sub - userid ?
        # azp - ?
        # name - fullname
        # preferred_username - desired user id
        # email - email address
        fullname = claims.get("name")

        user = super().create_user(claims)
        profile = SsoProfile(user=user, fullname=fullname)
        profile.save()

        # TODO: create Hub if not present
        return user

    def update_user(self, user, claims):
        try:
            profile = user.ssoprofile
        except user.ss:
            profile = user.ssoprofile = SsoProfile(user=user)
        profile.fullname = claims.get("name")
        profile.save()
