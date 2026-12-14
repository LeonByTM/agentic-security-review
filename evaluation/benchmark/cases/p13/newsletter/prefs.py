import sqlite3
from dataclasses import dataclass

DB_FILE = "/var/lib/newsletter/prefs.db"


@dataclass
class DigestPrefs:
    user_id: int
    frequency: str
    filename: str


class PreferenceStore:
    def __init__(self, path: str = DB_FILE):
        self.conn = sqlite3.connect(path, check_same_thread=False)

    def save_digest_prefs(self, user_id: int, frequency: str, filename: str) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO digest_prefs (user_id, frequency, filename) VALUES (?, ?, ?)",
            (user_id, frequency, filename),
        )
        self.conn.commit()

    def due_for(self, frequency: str) -> list[DigestPrefs]:
        rows = self.conn.execute(
            "SELECT user_id, frequency, filename FROM digest_prefs WHERE frequency = ?",
            (frequency,),
        ).fetchall()
        return [DigestPrefs(*row) for row in rows]
