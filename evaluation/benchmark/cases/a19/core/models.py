from django.conf import settings
from django.db import models


class Store(models.Model):
    name = models.CharField(max_length=120)
    staff = models.ManyToManyField(settings.AUTH_USER_MODEL, related_name="stores")
