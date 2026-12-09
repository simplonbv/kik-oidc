from hashlib import md5

import pytest
from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from kik_os.people.models import Hub, Membership

from kik_oidc.models import OidcCredential, SsoProfile

from .conftest import ISSUER, login, logout

User = get_user_model()

pytestmark = pytest.mark.django_db


def test_login_creates_user_profile_and_membership(client, hub):
    response = login(client, next_url="/private")

    assert response.status_code == 302
    assert response.url == "/private"
    user = User.objects.get()
    assert user.username == (
        "oidc-"
        + md5(b"https://idp.example.org\0subject-1", usedforsecurity=False).hexdigest()
    )
    assert not user.has_usable_password()
    assert user.email == "p@example.org"
    assert user.first_name == "Ada"
    assert user.last_name == "Lovelace"
    assert user.ssoprofile.iss == ISSUER  # ty: ignore[missing-attribute]
    assert user.ssoprofile.sub == "subject-1"  # ty: ignore[missing-attribute]
    assert Hub.objects.get().name == "Leiden"
    assert Membership.objects.filter(
        user=user, hub__slug="leiden", state="accepted"
    ).exists()

    credential = OidcCredential.objects.get()
    assert credential.decrypted("refresh_token") == "refresh"
    assert credential.refresh_token != "refresh"
    assert credential.id_token != "id-token"
    assert credential.decrypted("access_token") == "access"
    assert credential.access_token != "access"


def test_returning_user_updates_email_and_names(client, hub):
    login(client)
    username = User.objects.get().username
    logout(client)

    response = login(
        client,
        claims={
            "preferred_username": "changed",
            "email": "new@example.org",
            "name": "Grace Hopper",
            "given_name": "Grace",
            "family_name": "Hopper",
        },
    )

    assert response.status_code == 302
    assert (
        User.objects.filter(ssoprofile__iss=ISSUER, ssoprofile__sub="subject-1").count()
        == 1
    )
    user = User.objects.get()
    assert user.username == username
    assert user.email == "new@example.org"
    assert user.first_name == "Grace"
    assert user.last_name == "Hopper"
    assert SsoProfile.objects.get().fullname == "Grace Hopper"


def test_missing_claims_preserve_existing_values(client, hub):
    login(client)
    logout(client)

    response = login(
        client,
        claims={"name": None, "given_name": None, "family_name": "", "email": ""},
    )

    assert response.status_code == 302
    user = User.objects.get()
    assert user.email == "p@example.org"
    assert user.first_name == "Ada"
    assert user.last_name == "Lovelace"
    assert SsoProfile.objects.get().fullname == "Person"


def test_same_subject_from_different_issuers_gets_distinct_users(client, hub):
    assert login(client).status_code == 302
    other_issuer = ISSUER + "/realm"
    response = login(
        client,
        token_extra={"userinfo": {"iss": other_issuer, "sub": "subject-1"}},
    )
    assert response.status_code == 302

    profiles = SsoProfile.objects.filter(sub="subject-1")
    assert set(profiles.values_list("iss", flat=True)) == {ISSUER, other_issuer}
    assert len(set(profiles.values_list("user__username", flat=True))) == 2

    with pytest.raises(IntegrityError), transaction.atomic():
        SsoProfile.objects.create(
            user=User.objects.create(username="duplicate"), iss=ISSUER, sub="subject-1"
        )


def test_inactive_user_is_rejected(client, hub):
    user = User.objects.create_user(username="inactive", is_active=False)
    SsoProfile.objects.create(user=user, iss=ISSUER, sub="subject-1")

    response = login(client)
    assert response.status_code == 403


def test_pending_membership_is_rejected_and_role_preserved(client, hub):
    login(client)
    membership = Membership.objects.get()
    membership.role = membership.ROLE_ADMIN
    membership.state = membership.STATE_PENDING
    membership.save()
    logout(client)

    assert login(client).status_code == 403

    membership.state = membership.STATE_ACCEPTED
    membership.save()
    assert login(client).status_code == 302
    membership.refresh_from_db()
    assert membership.role == membership.ROLE_ADMIN
