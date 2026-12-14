from dataclasses import dataclass, field
from datetime import datetime


class NotFound(Exception):
    pass


class PermissionDenied(Exception):
    pass


@dataclass
class User:
    id: int
    email: str


@dataclass
class Share:
    user_id: int
    level: str


@dataclass
class Folder:
    id: int
    owner_id: int
    name: str
    shares: list[Share] = field(default_factory=list)


@dataclass
class StoredFile:
    id: int
    folder_id: int
    name: str
    size: int
    updated_at: datetime
