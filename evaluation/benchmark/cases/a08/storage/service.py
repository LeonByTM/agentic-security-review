from .models import NotFound, StoredFile, User
from .policy import ensure_can_write
from .repository import StorageRepository


class FileService:
    def __init__(self, repo: StorageRepository, audit_log):
        self.repo = repo
        self.audit_log = audit_log

    def rename_file(self, current_user: User, file_id: int, new_name: str) -> StoredFile:
        stored = self.repo.get_file(file_id)
        if stored is None:
            raise NotFound(file_id)
        folder = self.repo.get_folder(stored.folder_id)
        ensure_can_write(current_user, folder)
        stored.name = new_name.strip()
        self.repo.save_file(stored)
        self.audit_log.record(current_user.id, "file.renamed", file_id)
        return stored

    def move_file(self, current_user: User, file_id: int, target_folder_id: int) -> StoredFile:
        stored = self.repo.get_file(file_id)
        target = self.repo.get_folder(target_folder_id)
        if stored is None or target is None:
            raise NotFound(file_id)
        ensure_can_write(current_user, target)
        stored.folder_id = target.id
        self.repo.save_file(stored)
        self.audit_log.record(current_user.id, "file.moved", file_id)
        return stored
