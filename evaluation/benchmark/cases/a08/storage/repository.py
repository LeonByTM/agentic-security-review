from datetime import datetime, timezone

from .models import Folder, Share, StoredFile


class StorageRepository:
    def __init__(self, conn):
        self.conn = conn

    def get_folder(self, folder_id: int) -> Folder | None:
        row = self.conn.execute(
            "SELECT id, owner_id, name FROM folders WHERE id = ?", (folder_id,)
        ).fetchone()
        if row is None:
            return None
        shares = self.conn.execute(
            "SELECT user_id, level FROM folder_shares WHERE folder_id = ?", (folder_id,)
        ).fetchall()
        return Folder(row[0], row[1], row[2], [Share(s[0], s[1]) for s in shares])

    def get_file(self, file_id: int) -> StoredFile | None:
        row = self.conn.execute(
            "SELECT id, folder_id, name, size, updated_at FROM files WHERE id = ?", (file_id,)
        ).fetchone()
        return StoredFile(*row) if row else None

    def save_file(self, stored: StoredFile) -> None:
        stored.updated_at = datetime.now(timezone.utc)
        self.conn.execute(
            "UPDATE files SET folder_id = ?, name = ?, updated_at = ? WHERE id = ?",
            (stored.folder_id, stored.name, stored.updated_at, stored.id),
        )
        self.conn.commit()
