import os

from flask import send_file

SHARE_ROOT = "/srv/fileshare/data"


def _share_dir(share_id: int) -> str:
    return os.path.join(SHARE_ROOT, str(share_id))


def send_shared(share_id: int, name: str):
    path = os.path.join(_share_dir(share_id), name)
    return send_file(path, as_attachment=True)


def list_shared(share_id: int) -> list[str]:
    return sorted(os.listdir(_share_dir(share_id)))


def remove_shared(share_id: int, name: str) -> None:
    path = os.path.join(_share_dir(share_id), name)
    if os.path.isfile(path):
        os.remove(path)
