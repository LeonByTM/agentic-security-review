import os


class PathOutsideBase(ValueError):
    pass


def safe_join(base: str, *parts: str) -> str:
    base_real = os.path.realpath(base)
    candidate = os.path.realpath(os.path.join(base_real, *parts))
    if os.path.commonpath([base_real, candidate]) != base_real:
        raise PathOutsideBase(candidate)
    return candidate
