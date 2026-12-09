from datetime import UTC, datetime, timedelta

import requests
from authlib.integrations.base_client import OAuthError
from django.contrib.auth import logout as django_logout
from django.contrib.sessions.models import Session
from django.db import transaction
from django.utils import timezone

from kik_oidc.models import OidcCredential
from kik_oidc.tokens import OIDC_REQUEST_KEY


def _timestamp(value):
    if value is None:
        return None
    return timezone.datetime.fromtimestamp(float(value), tz=UTC)


def bind_credentials(request, user, token):
    expires_at = _timestamp(token.get("expires_at"))
    if expires_at is None and token.get("expires_in") is not None:
        expires_at = timezone.now() + timedelta(seconds=float(token["expires_in"]))
    if expires_at is None:
        raise ValueError("OIDC token response has no access-token expiry.")
    hard_deadline = min(
        datetime.max.replace(tzinfo=UTC) if token.get("refresh_token") else expires_at,
        request.session.get_expiry_date(),
    )
    credential = OidcCredential(
        session_id=request.session.session_key,
        user=user,
        expires_at=expires_at,
        hard_deadline=hard_deadline,
        refresh_deadline=_timestamp(token.get("refresh_expires_at")),
    )
    if (
        credential.refresh_deadline is None
        and token.get("refresh_expires_in") is not None
    ):
        credential.refresh_deadline = timezone.now() + timedelta(
            seconds=float(token["refresh_expires_in"])
        )
    credential.set_tokens(
        access_token=token.get("access_token") or "",
        refresh_token=token.get("refresh_token") or "",
        id_token=token.get("id_token") or "",
    )
    credential.save()
    request.session[OIDC_REQUEST_KEY] = True
    request.session.save()


def _definitive_error(error):
    if isinstance(error, OAuthError):
        return True
    if isinstance(error, requests.RequestException) and error.response is not None:
        return 400 <= error.response.status_code < 500
    return False


def check_session(request):
    if not request.user.is_authenticated:
        return
    credential = OidcCredential.objects.filter(
        session_id=request.session.session_key
    ).first()
    if credential is None:
        if request.session.get(OIDC_REQUEST_KEY):
            django_logout(request)
        return
    now = timezone.now()
    if now >= credential.hard_deadline or (
        credential.refresh_deadline is not None and now >= credential.refresh_deadline
    ):
        django_logout(request)
        credential.delete()
        return
    if now < credential.expires_at - timedelta(seconds=60):
        return
    if not credential.refresh_token:
        if now >= credential.expires_at:
            django_logout(request)
            credential.delete()
        return
    return _refresh(request, credential, now)


#: Errors a refresh can raise; see :func:`refresh_credential`.
REFRESH_ERRORS = (
    OidcCredential.DoesNotExist,
    ValueError,
    OAuthError,
    requests.RequestException,
    OSError,
    KeyError,
    TypeError,
)


def refresh_credential(credential, now):
    """Refresh *credential*'s tokens at the provider and return the saved row.

    The row is locked while refreshing, and refreshed only when its access
    token is missing or expires within a minute: a concurrent refresh that
    finished first is reused. Raises one of :data:`REFRESH_ERRORS` on failure
    and leaves the session alone; deciding to log out is the caller's job.
    """
    from kik_oidc import oauth
    from kik_oidc.tokens import refresh

    with transaction.atomic():
        credential = OidcCredential.objects.select_for_update().get(
            pk=credential.pk, session_id=credential.session_id
        )
        if credential.access_token and now < credential.expires_at - timedelta(
            seconds=60
        ):
            return credential
        token = refresh(oauth.oidc, credential)
        credential.expires_at = _timestamp(token.get("expires_at"))
        if credential.expires_at is None:
            credential.expires_at = now + timedelta(seconds=float(token["expires_in"]))
        credential.refreshed_at = timezone.now()
        credential.set_tokens(access_token=token.get("access_token") or "")
        if token.get("refresh_token"):
            credential.set_tokens(refresh_token=token["refresh_token"])
        if token.get("refresh_expires_at") is not None:
            credential.refresh_deadline = _timestamp(token["refresh_expires_at"])
        elif token.get("refresh_expires_in") is not None:
            credential.refresh_deadline = timezone.now() + timedelta(
                seconds=float(token["refresh_expires_in"])
            )
        # Keep the already validated ID token: a refresh response's token
        # has not passed login's nonce/issuer/client/subject validation.
        credential.save()
    return credential


def _refresh(request, credential, now):
    if credential.session_id != request.session.session_key:
        django_logout(request)
        return None
    try:
        refresh_credential(credential, now)
    except (OidcCredential.DoesNotExist, ValueError):
        django_logout(request)
        return None
    except REFRESH_ERRORS as error:
        if _definitive_error(error):
            django_logout(request)
            OidcCredential.objects.filter(pk=credential.pk).delete()
            return None
        if now >= credential.expires_at:
            from django.http import HttpResponse

            return HttpResponse(
                "Identity provider temporarily unavailable.", status=503
            )
    return None


def logout_credentials(request):
    credential = OidcCredential.objects.filter(
        session_id=request.session.session_key
    ).first()
    if credential is None:
        return None
    # Delete before logout or a provider request. The foreign key cascades on
    # normal session cleanup; a racing refresh cannot recreate this row.
    credential.delete()
    try:
        return credential.decrypted("id_token") or None
    except ValueError:
        return None


def cleanup():
    OidcCredential.objects.filter(session__expire_date__lt=timezone.now()).delete()


__all__ = [
    "Session",
    "bind_credentials",
    "check_session",
    "cleanup",
    "logout_credentials",
    "refresh_credential",
]
