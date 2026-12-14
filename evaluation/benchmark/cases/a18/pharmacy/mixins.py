class ActiveRecordsMixin:
    def get_queryset(self):
        return super().get_queryset().filter(deleted_at__isnull=True)


class PatientContextMixin:
    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["patient"] = self.request.user.patient_profile
        return context
