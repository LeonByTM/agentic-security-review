import tarfile
from pathlib import Path

from flask import Flask, jsonify, request

app = Flask(__name__)

DATASET_ROOT = Path("/data/warehouse/datasets").resolve()


class ArchiveRejected(Exception):
    pass


@app.errorhandler(ArchiveRejected)
def rejected(exc):
    return jsonify(error=str(exc)), 400


def checked_members(tar: tarfile.TarFile, dest: Path):
    for member in tar.getmembers():
        if not (member.isfile() or member.isdir()):
            raise ArchiveRejected(f"unsupported member type: {member.name}")
        target = (dest / member.name).resolve()
        if not target.is_relative_to(dest):
            raise ArchiveRejected(f"member outside destination: {member.name}")
        yield member


@app.post("/datasets/<int:dataset_id>/archive")
def upload_dataset(dataset_id: int):
    dest = (DATASET_ROOT / str(dataset_id)).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=request.files["archive"].stream, mode="r:*") as tar:
        members = list(checked_members(tar, dest))
        tar.extractall(dest, members=members)
    return jsonify(extracted=len(members)), 201
