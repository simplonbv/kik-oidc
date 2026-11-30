import hashlib

from django.contrib.auth import get_user_model
from django.db import transaction

from kik_oidc.hubs import ensure_hub
from kik_oidc.models import SsoProfile

User = get_user_model()


def _username(claims):
    digest = hashlib.md5(
        f"{claims['iss']}\0{claims['sub']}".encode(), usedforsecurity=False
    ).hexdigest()
    return f"oidc-{digest}"


class SsoAuthenticationBackend:
    @transaction.atomic
    def authenticate(self, request, claims=None):
        if (
            not claims
            or not isinstance(claims.get("iss"), str)
            or not claims["iss"]
            or not isinstance(claims.get("sub"), str)
            or not claims["sub"]
        ):
            return None
        iss, sub = claims["iss"], claims["sub"]
        with transaction.atomic():
            profile = (
                SsoProfile.objects.select_related("user")
                .filter(iss=iss, sub=sub)
                .first()
            )
            if profile is not None:
                user = profile.user
                if not user.is_active:
                    return None
                if claims.get("email") is not None and user.email != claims["email"]:
                    user.email = claims["email"]
                    user.save(update_fields=["email"])
                if profile.fullname != (claims.get("name") or ""):
                    profile.fullname = claims.get("name") or ""
                    profile.save(update_fields=["fullname"])
            else:
                user = User(
                    username=_username(claims),
                    email=claims.get("email") or "",
                )
                user.set_unusable_password()
                user.save()
                SsoProfile.objects.create(
                    user=user, iss=iss, sub=sub, fullname=claims.get("name") or ""
                )
            return user if ensure_hub(user, claims.get("organization")) else None

    def get_user(self, user_id):
        return User.objects.filter(pk=user_id).first()
