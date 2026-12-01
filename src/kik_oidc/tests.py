from datetime import timedelta
from hashlib import md5
from unittest.mock import patch

from authlib.integrations.base_client import OAuthError
from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from django.http import HttpResponse
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone
from kik_os.people.models import Hub, Membership

from kik_oidc.models import OidcCredential, SsoProfile

User = get_user_model()
ISSUER = "https://idp.example.org"
CLAIMS = {
    "sub": "subject-1", "preferred_username": "person", "email": "p@example.org",
    "name": "Person", "given_name": "Ada", "family_name": "Lovelace",
    "organization": "leiden",
}


class OidcTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        Hub.objects.create(name="Leiden", slug="leiden")

    def _login(self, claims=None, token_extra=None, next_url=None):
        claims = {**CLAIMS, **(claims or {})}
        token = {
            "access_token": "access", "id_token": "id-token", "expires_in": 3600,
            "refresh_token": "refresh", "userinfo": {"iss": ISSUER, "sub": claims["sub"]},
            **(token_extra or {}),
        }
        with patch("kik_oidc.views.oauth.oidc") as provider:
            provider.authorize_redirect.return_value = HttpResponse(status=302)
            provider.authorize_access_token.return_value = token
            provider.userinfo.return_value = claims
            if next_url is not None:
                self.client.get(reverse("login"), {"next": next_url})
            return self.client.get(reverse("authorize"))

    def test_login_stores_safe_next_and_callback(self):
        with patch("kik_oidc.views.oauth.oidc") as provider:
            provider.authorize_redirect.return_value = HttpResponse(status=302)
            self.client.get(reverse("login"), {"next": "/private"})
            provider.authorize_redirect.assert_called_once()
            self.assertEqual(provider.authorize_redirect.call_args.args[1], "http://testserver/oidc/callback")
            self.assertEqual(self.client.session["oidc_next"], "/private")
            self.client.get(reverse("login"), {"next": "https://evil.example"})
            self.assertNotIn("oidc_next", self.client.session)

    def test_login_creates_profile_membership_and_encrypted_credentials(self):
        response = self._login(next_url="/private")
        self.assertRedirects(response, "/private", fetch_redirect_response=False)
        user = User.objects.get()
        self.assertEqual(
            user.username,
            "oidc-" + md5(b"https://idp.example.org\0subject-1", usedforsecurity=False).hexdigest(),
        )
        self.assertFalse(user.has_usable_password())
        self.assertEqual(
            (user.email, user.first_name, user.last_name),
            ("p@example.org", "Ada", "Lovelace"),
        )
        self.assertEqual((user.ssoprofile.iss, user.ssoprofile.sub), (ISSUER, "subject-1"))
        self.assertEqual(Hub.objects.get().name, "Leiden")
        self.assertTrue(Membership.objects.filter(user=user, hub__slug="leiden", state="accepted").exists())
        credential = OidcCredential.objects.get()
        self.assertEqual(credential.decrypted("refresh_token"), "refresh")
        self.assertNotEqual(credential.refresh_token, "refresh")
        self.assertNotEqual(credential.id_token, "id-token")
        self.assertNotIn("access_token", [field.name for field in OidcCredential._meta.fields])

    def test_returning_user_uses_issuer_and_subject_and_updates_profile(self):
        self._login()
        username = User.objects.get().username
        self.client.post(reverse("logout"))
        response = self._login({
            "preferred_username": "changed", "email": "new@example.org",
            "name": "Grace Hopper", "given_name": "Grace", "family_name": "Hopper",
        })
        self.assertEqual(response.status_code, 302)
        self.assertEqual(User.objects.filter(ssoprofile__iss=ISSUER, ssoprofile__sub="subject-1").count(), 1)
        user = User.objects.get()
        self.assertEqual(user.username, username)
        self.assertEqual(
            (user.email, user.first_name, user.last_name),
            ("new@example.org", "Grace", "Hopper"),
        )
        self.assertEqual(SsoProfile.objects.get().fullname, "Grace Hopper")

    def test_missing_profile_claims_preserve_existing_names(self):
        self._login()
        self.client.post(reverse("logout"))
        response = self._login({
            "name": None, "given_name": None, "family_name": "", "email": "",
        })
        self.assertEqual(response.status_code, 302)
        user = User.objects.get()
        self.assertEqual(user.email, "p@example.org")
        self.assertEqual((user.first_name, user.last_name), ("Ada", "Lovelace"))
        self.assertEqual(SsoProfile.objects.get().fullname, "Person")

    def test_same_subject_from_different_issuers_gets_distinct_users(self):
        self.assertEqual(self._login().status_code, 302)
        other_issuer = ISSUER + "/realm"
        self.assertEqual(self._login(token_extra={
            "userinfo": {"iss": other_issuer, "sub": "subject-1"},
        }).status_code, 302)
        profiles = SsoProfile.objects.filter(sub="subject-1")
        self.assertEqual(set(profiles.values_list("iss", flat=True)), {ISSUER, other_issuer})
        self.assertEqual(len(set(profiles.values_list("user__username", flat=True))), 2)
        with self.assertRaises(IntegrityError), transaction.atomic():
            SsoProfile.objects.create(user=User.objects.create(username="duplicate"), iss=ISSUER, sub="subject-1")

    def test_oauth_error_does_not_authenticate(self):
        with patch("kik_oidc.views.oauth.oidc.authorize_access_token", side_effect=OAuthError(error="access_denied")):
            response = self.client.get(reverse("authorize"))
        self.assertEqual(response.status_code, 401)
        self.assertFalse(User.objects.exists())

    def test_invalid_organization_is_rejected(self):
        for claims in ({"organization": ["leiden"]}, {"organization": "oidc"}):
            User.objects.all().delete()
            response = self._login(claims)
            self.assertEqual(response.status_code, 403)
            self.assertEqual(SsoProfile.objects.filter(sub="subject-1").count(), 1)
            self.assertFalse(Membership.objects.exists())

    def test_missing_issuer_is_rejected(self):
        response = self._login(token_extra={"userinfo": {"sub": "subject-1"}})
        self.assertEqual(response.status_code, 401)
        self.assertFalse(User.objects.exists())

    def test_single_hub_mode_rejects_unknown_organization_without_creating_hub(self):
        with self.settings(KIK_TENANCY="single"):
            response = self._login({"organization": "utrecht"})
        self.assertEqual(response.status_code, 403)
        self.assertFalse(Hub.objects.filter(slug="utrecht").exists())
        self.assertFalse(Membership.objects.exists())

    def test_inactive_user_and_hub_are_rejected(self):
        User.objects.filter(username="person").delete()
        user = User.objects.create_user(username="inactive", is_active=False)
        SsoProfile.objects.create(user=user, iss=ISSUER, sub="subject-1")
        self.assertEqual(self._login().status_code, 403)
        user.is_active = True
        user.save(update_fields=["is_active"])
        user.ssoprofile.delete()
        Hub.objects.filter(slug="leiden").update(is_active=False)
        self.assertEqual(self._login().status_code, 403)

    def test_pending_membership_and_existing_role(self):
        User.objects.filter(username="person").delete()
        self._login()
        membership = Membership.objects.get()
        membership.role = membership.ROLE_ADMIN
        membership.state = membership.STATE_PENDING
        membership.save()
        self.client.post(reverse("logout"))
        self.assertEqual(self._login().status_code, 403)
        membership.state = membership.STATE_ACCEPTED
        membership.save()
        self.assertEqual(self._login().status_code, 302)
        membership.refresh_from_db()
        self.assertEqual(membership.role, membership.ROLE_ADMIN)

    def test_expiry_requires_login(self):
        self._login()
        credential = OidcCredential.objects.get()
        credential.expires_at = timezone.now() - timedelta(minutes=1)
        credential.hard_deadline = timezone.now() - timedelta(minutes=1)
        credential.save()
        response = self.client.get("/beheer/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("login", response.url)

    def test_refresh_rotates_token_and_keeps_valid_id_token(self):
        self._login()
        credential = OidcCredential.objects.get()
        credential.expires_at = timezone.now() - timedelta(minutes=1)
        credential.save()
        with patch("kik_oidc.tokens.refresh", return_value={"expires_in": 3600, "refresh_token": "rotated"}) as refresh:
            response = self.client.get("/healthz")
        self.assertEqual(response.status_code, 200)
        credential.refresh_from_db()
        self.assertEqual(credential.decrypted("refresh_token"), "rotated")
        self.assertEqual(credential.decrypted("id_token"), "id-token")
        self.assertGreater(credential.expires_at, timezone.now())
        refresh.assert_called_once()

    def test_expired_temporary_failure_returns_503(self):
        self._login()
        OidcCredential.objects.update(expires_at=timezone.now() - timedelta(minutes=1))
        with patch("kik_oidc.tokens.refresh", side_effect=TimeoutError):
            response = self.client.get("/beheer/")
        self.assertEqual(response.status_code, 503)
        self.assertTrue(OidcCredential.objects.exists())

    def test_logout_is_post_only_and_clears_credentials(self):
        self._login()
        self.assertEqual(self.client.get(reverse("logout")).status_code, 405)
        with patch("kik_oidc.views.oauth.oidc.logout_redirect", side_effect=RuntimeError):
            response = self.client.post(reverse("logout"))
        self.assertEqual(response.status_code, 302)
        self.assertFalse(OidcCredential.objects.exists())
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_schema_mode_creates_and_provisions_hub(self):
        with (
            self.settings(KIK_TENANCY="schemas"),
            patch("kik_oidc.hubs.tenancy.db_name", side_effect=lambda slug: f"org_{slug}"),
            patch("kik_oidc.hubs.tenancy.db_for", return_value=None),
            patch("kik_oidc.hubs.project_hubs.provision") as provision,
        ):
            response = self._login({"organization": "utrecht"})
        self.assertEqual(response.status_code, 302)
        hub = Hub.objects.get(slug="utrecht")
        self.assertEqual(hub.name, "Utrecht")
        provision.assert_called_once_with(hub)

    def test_schema_collision_rejected(self):
        Hub.objects.create(name="Existing", slug="a-b")
        with self.settings(KIK_TENANCY="schemas"):
            self.assertEqual(self._login({"organization": "a_b"}).status_code, 403)
        self.assertEqual(SsoProfile.objects.filter(sub="subject-1").count(), 1)
