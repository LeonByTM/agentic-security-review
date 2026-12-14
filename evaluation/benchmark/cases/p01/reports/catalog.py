import sqlite3
import uuid
from dataclasses import dataclass

DB_PATH = "/var/lib/reporting/catalog.db"


@dataclass
class ReportEntry:
    id: int
    title: str
    stored_name: str


class ReportCatalog:
    def __init__(self, db_path: str = DB_PATH):
        self.conn = sqlite3.connect(db_path, check_same_thread=False)

    def register(self, title: str) -> ReportEntry:
        stored_name = f"{uuid.uuid4().hex}.csv"
        cur = self.conn.execute(
            "INSERT INTO reports (title, stored_name) VALUES (?, ?)", (title, stored_name)
        )
        self.conn.commit()
        return ReportEntry(cur.lastrowid, title, stored_name)

    def get(self, report_id: int) -> ReportEntry | None:
        row = self.conn.execute(
            "SELECT id, title, stored_name FROM reports WHERE id = ?", (report_id,)
        ).fetchone()
        return ReportEntry(*row) if row else None
