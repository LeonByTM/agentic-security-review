import os
from pathlib import Path
from urllib.parse import unquote

from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseBadRequest, JsonResponse
from django.views.decorators.http import require_POST

EXPORT_ROOT = Path(settings.MEDIA_ROOT, "exports").resolve()


@login_required
@require_POST
def delete_export(request):
    name = request.POST.get("name", "")
    user_dir = EXPORT_ROOT / str(request.user.pk)
    candidate = (user_dir / name).resolve()
    if not candidate.is_relative_to(user_dir):
        return HttpResponseBadRequest("invalid export name")
    target = os.path.join(user_dir, unquote(name))
    if os.path.isfile(target):
        os.remove(target)
    return JsonResponse({"deleted": name})
