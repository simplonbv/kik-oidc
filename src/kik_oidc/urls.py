from django.urls import path

from . import views

urlpatterns = [
    path("login", views.login, name="login"),
    path("callback", views.authorize, name="authorize"),
    path("logged-out", views.logged_out, name="logged_out"),
]
