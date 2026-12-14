import functools
from pathlib import Path

from flask import abort, request

SHARE_ROOT = Path("/mnt/team-share").resolve()


def confined_path(param: str):
    def decorator(view):
        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            raw = request.args.get(param, "")
            resolved = (SHARE_ROOT / raw).resolve()
            if not resolved.is_relative_to(SHARE_ROOT):
                abort(404)
            kwargs[param] = resolved
            return view(*args, **kwargs)

        return wrapper

    return decorator
