from datetime import timedelta
from unittest.mock import patch

import pytest
from django.urls import reverse
from django.utils import timezone

from kik_oidc.models import OidcCredential
from kik_oidc.tokens import NoAccessToken, access_token, bearer

from .conftest import expire_credential, login

pytestmark = pytest.mark.django_db


def test_expiry_requires_login(client, hub):
    login(client)
    expire_credential(hard_deadline=timezone.now() - timedelta(minutes=1))

    response = client.get("/beheer/")
    assert response.status_code == 302
    assert "login" in response.url


def test_refresh_rotates_token_and_keeps_valid_id_token(client, hub):
    login(client)
    credential = OidcCredential.objects.get()
    expire_credential()

    with patch(
        "kik_oidc.tokens.refresh",
        return_value={"expires_in": 3600, "refresh_token": "rotated"},
    ) as refresh:
        response = client.get(reverse("test_page"))

    assert response.status_code == 200
    credential.refresh_from_db()
    assert credential.decrypted("refresh_token") == "rotated"
    assert credential.decrypted("id_token") == "id-token"
    assert credential.expires_at > timezone.now()
    refresh.assert_called_once()


def test_expired_temporary_failure_returns_503(client, hub):
    login(client)
    expire_credential()

    with patch("kik_oidc.tokens.refresh", side_effect=TimeoutError):
        response = client.get("/beheer/")

    assert response.status_code == 503
    assert OidcCredential.objects.exists()


def test_logout_is_post_only_and_clears_credentials(client, hub):
    login(client)
    assert client.get(reverse("logout")).status_code == 405

    with patch("kik_oidc.views.oauth.oidc.logout_redirect", side_effect=RuntimeError):
        response = client.post(reverse("logout"))

    assert response.status_code == 302
    assert not OidcCredential.objects.exists()
    assert "_auth_user_id" not in client.session


def test_login_stores_access_token(client, hub):
    login(client)

    assert OidcCredential.objects.get().decrypted("access_token") == "access"


def test_refresh_replaces_access_token(client, hub):
    login(client)
    expire_credential()

    with patch(
        "kik_oidc.tokens.refresh",
        return_value={"expires_in": 3600, "access_token": "fresh"},
    ):
        client.get(reverse("test_page"))

    assert OidcCredential.objects.get().decrypted("access_token") == "fresh"


def test_access_token_returns_stored_token_without_refresh(client, hub):
    login(client)

    with patch("kik_oidc.tokens.refresh") as refresh:
        assert access_token(client.session.session_key) == "access"

    refresh.assert_not_called()


def test_access_token_refreshes_near_expiry(client, hub):
    login(client)
    OidcCredential.objects.update(expires_at=timezone.now() + timedelta(seconds=30))

    with patch(
        "kik_oidc.tokens.refresh",
        return_value={"expires_in": 300, "access_token": "fresh"},
    ) as refresh:
        assert access_token(client.session.session_key) == "fresh"

    refresh.assert_called_once()
    assert OidcCredential.objects.get().expires_at > timezone.now() + timedelta(
        minutes=4
    )


def test_access_token_refreshes_rows_without_access_token(client, hub):
    login(client)
    OidcCredential.objects.update(access_token="")

    with patch(
        "kik_oidc.tokens.refresh",
        return_value={"expires_in": 300, "access_token": "fresh"},
    ):
        assert access_token(client.session.session_key) == "fresh"


def test_access_token_without_credentials_raises(client, hub):
    with pytest.raises(NoAccessToken):
        access_token("")
    with pytest.raises(NoAccessToken):
        access_token("unknown-session")


def test_access_token_after_hard_deadline_raises(client, hub):
    login(client)
    expire_credential(hard_deadline=timezone.now() - timedelta(minutes=1))

    with pytest.raises(NoAccessToken):
        access_token(client.session.session_key)


def test_access_token_failed_refresh_raises_and_keeps_session(client, hub):
    login(client)
    expire_credential()

    with (
        patch("kik_oidc.tokens.refresh", side_effect=TimeoutError),
        pytest.raises(NoAccessToken),
    ):
        access_token(client.session.session_key)

    assert OidcCredential.objects.exists()
    assert "_auth_user_id" in client.session


def test_bearer_returns_token_callable(client, hub, rf):
    login(client)
    request = rf.get("/")
    request.session = client.session
    request.user = OidcCredential.objects.get().user

    token = bearer(request)

    assert token is not None
    assert token() == "access"


def test_bearer_without_session_is_none(rf):
    from django.contrib.auth.models import AnonymousUser

    request = rf.get("/")
    request.user = AnonymousUser()

    assert bearer(request) is None
