import os
import shutil
import tempfile

from flask import Flask, jsonify, request

app = Flask(__name__)

AVATAR_DIR = "/srv/community/avatars"
ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif"}


def clean_filename(name: str) -> str:
    return name.replace("../", "").replace("..\\", "")


@app.post("/profile/avatar")
def upload_avatar():
    upload = request.files["avatar"]
    filename = clean_filename(upload.filename or "")
    if os.path.splitext(filename)[1].lower() not in ALLOWED_EXTENSIONS:
        return jsonify(error="unsupported type"), 400
    fd, tmp_path = tempfile.mkstemp(suffix=".upload")
    os.close(fd)
    upload.save(tmp_path)
    shutil.move(tmp_path, os.path.join(AVATAR_DIR, filename))
    return jsonify(avatar=filename), 201
