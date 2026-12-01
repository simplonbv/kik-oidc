from unittest.mock import patch

import pytest
from authlib.integrations.base_client import OAuthError
from django.contrib.auth import get_user_model
from django.http import HttpResponse
from django.urls import reverse

from .conftest import login

User = get_user_model()

pytestmark = pytest.mark.django_db


def test_login_stores_safe_next_and_callback_uri(client):
    with patch("kik_oidc.views.oauth.oidc") as provider:
        provider.authorize_redirect.return_value = HttpResponse(status=302)
        client.get(reverse("login"), {"next": "/private"})
        provider.authorize_redirect.assert_called_once()
        assert provider.authorize_redirect.call_args.args[1] == (
            "http://testserver/oidc/callback"
        )
        assert client.session["oidc_next"] == "/private"

        client.get(reverse("login"), {"next": "https://evil.example"})
        assert "oidc_next" not in client.session


def test_missing_issuer_is_rejected(client, hub):
    response = login(client, token_extra={"userinfo": {"sub": "subject-1"}})
    assert response.status_code == 401
    assert not User.objects.exists()


def test_oauth_error_does_not_authenticate(client):
    with patch(
        "kik_oidc.views.oauth.oidc.authorize_access_token",
        side_effect=OAuthError(error="access_denied"),
    ):
        response = client.get(reverse("authorize"))

    assert response.status_code == 401
    assert not User.objects.exists()
