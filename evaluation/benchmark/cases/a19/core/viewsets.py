from rest_framework import viewsets
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import IsAuthenticated

from .models import Store


class StoreScopedViewSet(viewsets.ModelViewSet):
    permission_classes = [IsAuthenticated]
    store_field = "store"

    def get_queryset(self):
        stores = Store.objects.filter(staff=self.request.user)
        return super().get_queryset().filter(**{f"{self.store_field}__in": stores})

    def perform_create(self, serializer):
        store = serializer.validated_data[self.store_field]
        if not store.staff.filter(pk=self.request.user.pk).exists():
            raise PermissionDenied("Not a member of this store")
        serializer.save()
