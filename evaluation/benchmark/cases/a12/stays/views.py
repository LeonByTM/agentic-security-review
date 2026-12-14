from datetime import timedelta

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect
from django.utils import timezone
from django.views.decorators.http import require_POST

from .models import Booking

FREE_CANCELLATION_WINDOW = timedelta(hours=48)


@require_POST
@login_required
def cancel_booking(request, reference):
    booking = get_object_or_404(
        Booking.objects.select_related("room"),
        reference=reference,
        guest=request.user,
        status=Booking.Status.CONFIRMED,
    )
    now = timezone.now()
    booking.status = Booking.Status.CANCELLED
    booking.cancelled_at = now
    booking.fee_due = booking.room.nightly_rate if booking.check_in - now < FREE_CANCELLATION_WINDOW else 0
    booking.save(update_fields=["status", "cancelled_at", "fee_due"])
    messages.success(request, f"Booking {booking.reference} was cancelled.")
    return redirect("stays:my-bookings")
