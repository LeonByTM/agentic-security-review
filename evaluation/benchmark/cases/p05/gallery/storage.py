import mimetypes
import os

from flask import send_file

MEDIA_ROOT = "/var/www/gallery/media"


def send_media(relative: str):
    path = os.path.join(MEDIA_ROOT, relative)
    mime, _ = mimetypes.guess_type(path)
    return send_file(path, mimetype=mime or "application/octet-stream")
