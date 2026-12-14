from django.contrib.auth.decorators import login_required
from django.http import JsonResponse

from .models import Payslip
from .permissions import object_permission_required


@login_required
@object_permission_required(Payslip, owner_attr="employee.user_id", allow_perm="hr.view_all_payslips")
def payslip_detail(request, pk):
    payslip = Payslip.objects.select_related("employee").get(pk=pk)
    return JsonResponse(
        {
            "staff_number": payslip.employee.staff_number,
            "period": payslip.period.isoformat(),
            "gross": str(payslip.gross),
            "tax": str(payslip.tax),
            "net": str(payslip.net),
        }
    )
