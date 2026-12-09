from datetime import timedelta

from django.conf import settings
from django.utils import timezone

OIDC_REQUEST_KEY = "_kik_oidc_authenticated"


def refresh(client, credential):
    refresh_token = credential.decrypted("refresh_token")
    if not refresh_token:
        raise ValueError("No usable OIDC refresh token.")
    metadata = client.load_server_metadata()
    with client._get_oauth_client(**metadata) as session:
        session.token = {"refresh_token": refresh_token}
        return session.refresh_token(
            client.access_token_url or metadata["token_endpoint"],
            refresh_token=refresh_token,
            timeout=settings.OIDC_HTTP_TIMEOUT,
        )


class NoAccessToken(ValueError):
    """No usable access token for the session: it is unknown, expired, or
    could not be refreshed."""


def access_token(session_key):
    """A valid OIDC access token for the Django session *session_key*.

    Refreshes it at the provider when it expires within a minute. Safe to
    call outside a request, for example from a background worker: capture
    ``request.session.session_key`` before handing work to the worker.

    Never logs the user out; a failed refresh raises :class:`NoAccessToken`
    and the session middleware deals with the session on its next request.
    """
    from kik_oidc.models import OidcCredential
    from kik_oidc.sessions import REFRESH_ERRORS, refresh_credential

    if not session_key:
        raise NoAccessToken("No session.")
    credential = OidcCredential.objects.filter(session_id=session_key).first()
    if credential is None:
        raise NoAccessToken("No OIDC credentials for this session.")
    now = timezone.now()
    if now >= credential.hard_deadline or (
        credential.refresh_deadline is not None and now >= credential.refresh_deadline
    ):
        raise NoAccessToken("The OIDC session has expired.")
    if not credential.access_token or now >= credential.expires_at - timedelta(
        seconds=60
    ):
        try:
            credential = refresh_credential(credential, now)
        except REFRESH_ERRORS as error:
            raise NoAccessToken("Could not refresh the OIDC access token.") from error
    try:
        token = credential.decrypted("access_token")
    except ValueError as error:
        raise NoAccessToken(str(error)) from error
    if not token:
        raise NoAccessToken("The provider returned no access token.")
    return token


def bearer(request):
    """A zero-argument callable returning a valid access token for
    *request*'s session (:func:`access_token`), or ``None`` without a signed-in
    session. Made while the request is at hand, called later from anywhere:
    the ``USER_TOKEN`` hook of Kik-OS's assistant
    (``KIK_OS_ASSISTANT['USER_TOKEN'] = 'kik_oidc.tokens.bearer'``)."""
    session_key = getattr(getattr(request, "session", None), "session_key", None)
    if not session_key or not request.user.is_authenticated:
        return None

    def token():
        return access_token(session_key)

    return token
