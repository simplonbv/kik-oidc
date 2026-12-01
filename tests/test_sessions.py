from datetime import timedelta
from unittest.mock import patch

import pytest
from django.urls import reverse
from django.utils import timezone

from kik_oidc.models import OidcCredential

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
