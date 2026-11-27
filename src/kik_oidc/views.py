from django.http import HttpRequest, HttpResponse

from . import oauth

# Create your views here.


def login(request: HttpRequest) -> HttpResponse:
    redirect_uri = request.build_absolute_uri("/authorize")
    return oauth.oidc.authorize_redirect(request, redirect_uri)


def logout(request: HttpRequest):
    id_token = request.session.pop("id_token", None)
    redirect_uri = request.build_absolute_uri("/logged-out")
    return oauth.oidc.logout_redirect(
        request,
        post_logout_redirect=redirect_uri,
        id_token_hint=id_token,
    )


def logged_out(request: HttpRequest) -> HttpResponse:
    # state_data = oauth.oidc.validate_logout_response(request)
    return HttpResponse("You have been logged out")
