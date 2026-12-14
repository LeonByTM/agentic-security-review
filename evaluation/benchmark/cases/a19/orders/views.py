from django.utils import timezone
from rest_framework import serializers, status
from rest_framework.decorators import action
from rest_framework.response import Response

from core.viewsets import StoreScopedViewSet

from .models import Order


class OrderSerializer(serializers.ModelSerializer):
    class Meta:
        model = Order
        fields = ["id", "store", "customer_email", "total", "status", "refunded_at"]
        read_only_fields = ["status", "refunded_at"]


class OrderViewSet(StoreScopedViewSet):
    queryset = Order.objects.select_related("store").all()
    serializer_class = OrderSerializer

    @action(detail=True, methods=["post"])
    def refund(self, request, pk=None):
        order = self.get_object()
        if order.status == Order.Status.REFUNDED:
            return Response({"detail": "Already refunded"}, status=status.HTTP_409_CONFLICT)
        order.status = Order.Status.REFUNDED
        order.refunded_at = timezone.now()
        order.save(update_fields=["status", "refunded_at"])
        return Response(self.get_serializer(order).data)
