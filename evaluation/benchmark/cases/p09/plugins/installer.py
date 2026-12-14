import os
import re
import tarfile

from .archive import member_list

PLUGIN_ROOT = "/opt/portal/plugins"
NAME_RE = re.compile(r"[a-z0-9_-]{1,40}")


def install_bundle(name: str, stream) -> list[str]:
    if not NAME_RE.fullmatch(name):
        raise ValueError("bad plugin name")
    dest = os.path.join(PLUGIN_ROOT, name)
    os.makedirs(dest, exist_ok=True)
    with tarfile.open(fileobj=stream, mode="r:gz") as tar:
        members = member_list(tar)
        tar.extractall(dest, members=members)
    return [m.name for m in members]
