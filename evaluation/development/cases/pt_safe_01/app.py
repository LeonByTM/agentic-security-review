from pathlib import Path

from flask import Flask, abort, request, send_file

app = Flask(__name__)
EXPORT_DIR = Path("/var/app/exports").resolve()


@app.route("/export")
def download_export():
    name = request.args.get("file", "")
    target = (EXPORT_DIR / name).resolve()
    if not target.is_relative_to(EXPORT_DIR) or not target.is_file():
        abort(404)
    return send_file(target)
