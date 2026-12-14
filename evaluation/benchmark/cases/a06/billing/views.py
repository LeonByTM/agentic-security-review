from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from .models import Invoice


@require_GET
@login_required
def invoice_detail(request, number):
    invoice = get_object_or_404(Invoice, number=number, account__members=request.user)
    return JsonResponse(_invoice_payload(invoice))


def _invoice_payload(invoice):
    return {
        "number": invoice.number,
        "status": invoice.status,
        "issued_on": invoice.issued_on.isoformat(),
        "due_on": invoice.due_on.isoformat(),
        "total": str(invoice.total),
        "currency": invoice.currency,
        "lines": [
            {"description": line.description, "quantity": line.quantity, "amount": str(line.amount)}
            for line in invoice.lines.all()
        ],
    }


@require_POST
@login_required
def invoice_void(request, number):
    with transaction.atomic():
        invoice = get_object_or_404(Invoice.objects.select_for_update(), number=number)
        if invoice.status != Invoice.Status.OPEN:
            return JsonResponse({"error": "only open invoices can be voided"}, status=409)
        invoice.status = Invoice.Status.VOID
        invoice.voided_at = timezone.now()
        invoice.voided_by = request.user
        invoice.save(update_fields=["status", "voided_at", "voided_by"])
    return JsonResponse(_invoice_payload(invoice))
