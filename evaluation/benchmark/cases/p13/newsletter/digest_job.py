from pathlib import Path

from .pdf import build_digest_pdf
from .prefs import PreferenceStore

OUTPUT_ROOT = Path("/var/lib/newsletter/digests")


def run_weekly_digests(store: PreferenceStore | None = None) -> int:
    store = store or PreferenceStore()
    count = 0
    for prefs in store.due_for("weekly"):
        user_dir = OUTPUT_ROOT / str(prefs.user_id)
        user_dir.mkdir(parents=True, exist_ok=True)
        pdf_bytes = build_digest_pdf(prefs.user_id)
        (user_dir / prefs.filename).write_bytes(pdf_bytes)
        count += 1
    return count
