from pathlib import Path

from flask import Flask, abort, request

app = Flask(__name__)

DOCS_ROOT = Path("/srv/handbook/pages").resolve()


@app.get("/handbook")
def handbook_page():
    page = request.args.get("page", "index.md")
    target = (DOCS_ROOT / page).resolve()
    if not target.is_relative_to(DOCS_ROOT) or target.suffix != ".md":
        abort(404)
    if not target.is_file():
        abort(404)
    return target.read_text(encoding="utf-8"), 200, {"Content-Type": "text/markdown"}
