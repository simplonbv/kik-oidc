from django.conf import settings
from django.contrib.auth import views as auth_views
from django.http import HttpResponse
from django.urls import include, path
from kik_os.project.urls import urlpatterns as base_patterns

urlpatterns = [
    p for p in base_patterns if getattr(p, "name", None) not in {"login", "logout"}
]
urlpatterns.append(
    path("test-page/", lambda request: HttpResponse("ok"), name="test_page")
)
if settings.OIDC_REQUIRED:
    from kik_oidc.views import logout

    urlpatterns.insert(1, path("logout/", logout, name="logout"))
    urlpatterns.insert(2, path("oidc/", include("kik_oidc.urls")))
urlpatterns.insert(
    0,
    path(
        "login/",
        auth_views.LoginView.as_view(redirect_authenticated_user=True),
        name="login",
    ),
)
if not settings.OIDC_REQUIRED:
    urlpatterns.insert(
        1, path("logout/", auth_views.LogoutView.as_view(), name="logout")
    )
