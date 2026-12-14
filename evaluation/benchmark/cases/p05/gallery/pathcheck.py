import os


def is_under_root(root: str, relative: str) -> bool:
    candidate = os.path.join(root, relative)
    return candidate.startswith(root.rstrip("/") + "/")
