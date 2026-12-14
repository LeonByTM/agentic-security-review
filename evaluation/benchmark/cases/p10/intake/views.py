from django.http import HttpResponseBadRequest, JsonResponse
from django.views.decorators.http import require_POST

from .naming import clean_upload_name
from .store import save_incoming


@require_POST
def receive_document(request):
    upload = request.FILES.get("document")
    if upload is None:
        return HttpResponseBadRequest("missing document")
    name = clean_upload_name(upload.name)
    stored = save_incoming(name, upload.read())
    return JsonResponse({"stored_as": stored})
