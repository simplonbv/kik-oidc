from authlib.integrations.base_client import OAuthError
from django.conf import settings
from django.contrib.auth import (
    authenticate,
)
from django.contrib.auth import (
    login as django_login,
)
from django.contrib.auth import (
    logout as django_logout,
)
from django.db import transaction
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST

from . import oauth
from .hubs import OrganizationUnavailable
from .sessions import bind_credentials, logout_credentials


def _next(request):
    url = request.session.pop("oidc_next", "")
    return (
        url
        if url
        and url_has_allowed_host_and_scheme(
            url,
            allowed_hosts={request.get_host()},
            require_https=request.is_secure(),
        )
        else settings.LOGIN_REDIRECT_URL
    )


def login(request: HttpRequest) -> HttpResponse:
    next_url = request.GET.get("next", "")
    if next_url and url_has_allowed_host_and_scheme(
        next_url,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        request.session["oidc_next"] = next_url
    else:
        request.session.pop("oidc_next", None)
    redirect_uri = request.build_absolute_uri(reverse("authorize"))
    return oauth.oidc.authorize_redirect(request, redirect_uri)


def authorize(request: HttpRequest) -> HttpResponse:
    try:
        token = oauth.oidc.authorize_access_token(request)
        verified = token["userinfo"]
        userinfo = oauth.oidc.userinfo(token=token)
        if (
            not verified.get("iss")
            or not verified.get("sub")
            or userinfo.get("sub") != verified["sub"]
        ):
            return HttpResponse("Authentication failed.", status=401)
        claims = {**userinfo, "iss": verified["iss"]}
        try:
            with transaction.atomic():
                user = authenticate(request, claims=claims)
        except OrganizationUnavailable as exc:
            return organization_unavailable(request, exc.organization)
        if user is None:
            return HttpResponse("Authentication failed.", status=403)
        django_login(request, user)
        request.session.save()
        bind_credentials(request, user, token)
    except (OAuthError, KeyError):
        return HttpResponse("Authentication failed.", status=401)
    except (TypeError, ValueError):
        logout_credentials(request)
        django_logout(request)
        return HttpResponse("Authentication failed.", status=503)
    return redirect(_next(request))


def organization_unavailable(request: HttpRequest, organization: str) -> HttpResponse:
    """The sign-in was refused: the person's organization has no hub here
    (yet). Nothing was stored for them."""
    return render(
        request,
        "kik_oidc/organization_unavailable.html",
        {"organization": organization},
        status=403,
    )


@require_POST
def logout(request: HttpRequest) -> HttpResponse:
    id_token = logout_credentials(request)
    django_logout(request)
    redirect_uri = request.build_absolute_uri(reverse("logged_out"))
    if id_token:
        try:
            return oauth.oidc.logout_redirect(
                request,
                post_logout_redirect_uri=redirect_uri,
                id_token_hint=id_token,
            )
        except (OAuthError, KeyError, RuntimeError, ValueError):
            pass
    return redirect("logged_out")


def logged_out(request: HttpRequest) -> HttpResponse:
    return HttpResponse("You have been logged out")
