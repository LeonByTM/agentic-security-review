import os


def confine(root: str, user_path: str) -> str:
    """Join and verify that the result stays inside root."""
    root_real = os.path.realpath(root)
    candidate = os.path.realpath(os.path.join(root_real, user_path))
    if os.path.commonpath([root_real, candidate]) != root_real:
        raise PermissionError("path escapes root")
    return candidate
