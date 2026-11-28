from django.conf import settings

from kik_oidc.sessions import check_session


class OidcSessionMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated and not request.path_info.startswith(
            tuple(getattr(settings, "OIDC_PUBLIC_PATHS", ("/oidc/", "/logout/")))
        ):
            response = check_session(request)
            if response is not None:
                return response
        return self.get_response(request)
