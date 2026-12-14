from functools import wraps
from operator import attrgetter

from django.http import Http404
from django.shortcuts import get_object_or_404


def object_permission_required(model, owner_attr, url_kwarg="pk", allow_perm=None):
    get_owner_id = attrgetter(owner_attr)

    def decorator(view_func):
        @wraps(view_func)
        def _wrapped(request, *args, **kwargs):
            obj = get_object_or_404(model, pk=kwargs[url_kwarg])
            if allow_perm and request.user.has_perm(allow_perm):
                return view_func(request, *args, **kwargs)
            if get_owner_id(obj) != request.user.pk:
                raise Http404
            return view_func(request, *args, **kwargs)

        return _wrapped

    return decorator
