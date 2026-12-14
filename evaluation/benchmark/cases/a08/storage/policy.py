from .models import Folder, PermissionDenied, User


def can_write_folder(user: User, folder: Folder) -> bool:
    if folder.owner_id == user.id:
        return True
    return any(share.user_id == user.id and share.level == "write" for share in folder.shares)


def ensure_can_write(user: User, folder: Folder) -> None:
    if not can_write_folder(user, folder):
        raise PermissionDenied(f"user {user.id} cannot write to folder {folder.id}")
