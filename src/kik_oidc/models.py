from typing import ClassVar

from django.conf import settings
from django.contrib.auth.models import User
from django.db import models
from django.utils import timezone


class SsoProfile(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    iss = models.CharField()
    sub = models.CharField()
    fullname = models.CharField(blank=True, default="")

    class Meta:
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(
                fields=["iss", "sub"], name="kik_oidc_unique_iss_sub"
            )
        ]


class OidcCredential(models.Model):
    session = models.OneToOneField(
        "sessions.Session", on_delete=models.CASCADE, related_name="oidc_credential"
    )
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    access_token = models.TextField(blank=True, default="")
    refresh_token = models.TextField(blank=True, default="")
    id_token = models.TextField(blank=True, default="")
    expires_at = models.DateTimeField()
    refreshed_at = models.DateTimeField(default=timezone.now)
    hard_deadline = models.DateTimeField()
    refresh_deadline = models.DateTimeField(null=True, blank=True)

    class Meta:
        indexes: ClassVar[list[models.Index]] = [models.Index(fields=["expires_at"])]

    def decrypted(self, name):
        from kik_os.secret_box import box

        value = box().decrypt(getattr(self, name))
        if not value and getattr(self, name):
            raise ValueError(f"Could not decrypt OIDC {name.replace('_', ' ')}.")
        return value

    def set_tokens(self, *, access_token=None, refresh_token=None, id_token=None):
        from kik_os.secret_box import box

        encrypt = box().encrypt
        if access_token is not None:
            self.access_token = encrypt(access_token)
        if refresh_token is not None:
            self.refresh_token = encrypt(refresh_token)
        if id_token is not None:
            self.id_token = encrypt(id_token)
