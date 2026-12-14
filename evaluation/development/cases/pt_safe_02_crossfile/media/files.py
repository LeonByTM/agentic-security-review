import os

from .pathutil import confine

IMAGE_ROOT = "/var/media/images"


def load_image(relative: str) -> bytes:
    full = confine(IMAGE_ROOT, relative)
    with open(full, "rb") as fh:
        return fh.read()
