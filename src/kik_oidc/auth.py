import hashlib

from django.contrib.auth import get_user_model
from django.db import models, transaction

from kik_oidc.hubs import ensure_hub
from kik_oidc.models import SsoProfile

User = get_user_model()


def _username(claims):
    digest = hashlib.md5(
        f"{claims['iss']}\0{claims['sub']}".encode(), usedforsecurity=False
    ).hexdigest()
    return f"oidc-{digest}"


def update_from_claims(
    obj: models.Model, claims: dict[str, str], field_list: list[tuple[str, str]]
):
    changed = []
    for claim, field in field_list:
        v = claims.get(claim)
        if v and getattr(obj, field) != v:
            setattr(obj, field, v)
            changed.append(field)
    if changed:
        obj.save(update_fields=changed)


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
                update_from_claims(
                    user,
                    claims,
                    [
                        ("email", "email"),
                        ("given_name", "first_name"),
                        ("family_name", "last_name"),
                    ],
                )
                update_from_claims(profile, claims, [("name", "fullname")])
            else:
                user = User(
                    username=_username(claims),
                    email=claims.get("email") or "",
                    first_name=claims.get("given_name") or "",
                    last_name=claims.get("family_name") or "",
                )
                user.set_unusable_password()
                user.save()
                SsoProfile.objects.create(
                    user=user, iss=iss, sub=sub, fullname=claims.get("name") or ""
                )
            return user if ensure_hub(user, claims.get("organization")) else None

    def get_user(self, user_id):
        return User.objects.filter(pk=user_id).first()
