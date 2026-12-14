from django.conf import settings
from django.db import models


class Patient(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="patient_profile")
    date_of_birth = models.DateField()
    nhs_number = models.CharField(max_length=12, unique=True)


class Prescription(models.Model):
    patient = models.ForeignKey(Patient, on_delete=models.CASCADE, related_name="prescriptions")
    medication = models.CharField(max_length=200)
    dosage = models.CharField(max_length=120)
    prescriber = models.CharField(max_length=120)
    issued_on = models.DateField()
    repeats_left = models.PositiveSmallIntegerField(default=0)
    deleted_at = models.DateTimeField(null=True, blank=True)
