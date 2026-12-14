import os


def clean(path: str) -> str:
    """Normalize a user supplied path."""
    return os.path.normpath(path).replace("\\", "/")
