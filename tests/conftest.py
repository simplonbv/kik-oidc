from datetime import timedelta
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.http import HttpResponse
from django.urls import reverse
from django.utils import timezone
from kik_os.people.models import Hub

from kik_oidc.models import OidcCredential

User = get_user_model()

ISSUER = "https://idp.example.org"
CLAIMS = {
    "sub": "subject-1",
    "preferred_username": "person",
    "email": "p@example.org",
    "name": "Person",
    "given_name": "Ada",
    "family_name": "Lovelace",
    "organization": "leiden",
}


@pytest.fixture(autouse=True)
def mock_oidc_metadata():
    """Prevent real HTTP requests to the OIDC provider."""
    with patch("kik_oidc.views.oauth.oidc.load_server_metadata") as metadata:
        metadata.return_value = {
            "issuer": "https://idp.example.org",
            "authorization_endpoint": "https://idp.example.org/auth",
            "token_endpoint": "https://idp.example.org/token",
            "userinfo_endpoint": "https://idp.example.org/userinfo",
            "end_session_endpoint": "https://idp.example.org/logout",
        }
        yield


@pytest.fixture
def hub(db):
    return Hub.objects.create(name="Leiden", slug="leiden")


def login(client, claims=None, token_extra=None, next_url=None, **request_extra):
    claims = {**CLAIMS, **(claims or {})}
    token = {
        "access_token": "access",
        "id_token": "id-token",
        "expires_in": 3600,
        "refresh_token": "refresh",
        "userinfo": {"iss": ISSUER, "sub": claims["sub"]},
        **(token_extra or {}),
    }
    with patch("kik_oidc.views.oauth.oidc") as provider:
        provider.authorize_redirect.return_value = HttpResponse(status=302)
        provider.authorize_access_token.return_value = token
        provider.userinfo.return_value = claims
        provider.logout_redirect.side_effect = RuntimeError("No provider in tests")
        if next_url is not None:
            client.get(reverse("login"), {"next": next_url})
        return client.get(reverse("authorize"), **request_extra)


def logout(client):
    with patch("kik_oidc.views.oauth.oidc.logout_redirect", side_effect=RuntimeError):
        return client.post(reverse("logout"))


def expire_credential(**fields):
    OidcCredential.objects.update(
        expires_at=timezone.now() - timedelta(minutes=1), **fields
    )
