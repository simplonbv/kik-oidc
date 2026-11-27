from django.contrib.auth.models import User
from django.db import models


class SsoProfile(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    fullname = models.CharField()
