from django.db import models

from core.models import Store


class Order(models.Model):
    class Status(models.TextChoices):
        PAID = "paid"
        REFUNDED = "refunded"

    store = models.ForeignKey(Store, on_delete=models.PROTECT, related_name="orders")
    customer_email = models.EmailField()
    total = models.DecimalField(max_digits=10, decimal_places=2)
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.PAID)
    refunded_at = models.DateTimeField(null=True, blank=True)
