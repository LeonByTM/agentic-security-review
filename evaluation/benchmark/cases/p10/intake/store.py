import uuid
from pathlib import Path

INBOX = Path("/srv/intake/inbox")


def save_incoming(name: str, data: bytes) -> str:
    target = INBOX / f"{uuid.uuid4().hex[:12]}-{name}"
    target.write_bytes(data)
    return target.name
