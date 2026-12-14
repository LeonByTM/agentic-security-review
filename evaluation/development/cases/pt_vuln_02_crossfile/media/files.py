import os

from .pathutil import clean

IMAGE_ROOT = "/var/media/images"


def load_image(relative: str) -> bytes:
    full = os.path.join(IMAGE_ROOT, clean(relative))
    with open(full, "rb") as fh:
        return fh.read()
