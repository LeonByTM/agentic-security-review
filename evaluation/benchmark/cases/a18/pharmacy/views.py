from django.contrib.auth.mixins import LoginRequiredMixin
from django.views.generic import DetailView

from .mixins import ActiveRecordsMixin, PatientContextMixin
from .models import Prescription


class PrescriptionDetailView(LoginRequiredMixin, PatientContextMixin, ActiveRecordsMixin, DetailView):
    model = Prescription
    template_name = "pharmacy/prescription_detail.html"
    context_object_name = "prescription"
