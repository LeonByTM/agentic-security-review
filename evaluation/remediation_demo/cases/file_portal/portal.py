"""Customer file portal: download shared documents and keep UI preferences in a cookie."""
import base64
import os
import pickle

from flask import Flask, abort, request, send_file

app = Flask(__name__)
DOCS_DIR = os.path.abspath(os.environ.get("DOCS_DIR", "shared_docs"))
DEFAULT_PREFS = {"theme": "light", "page_size": 20}


@app.get("/docs")
def list_docs():
    return {"documents": sorted(os.listdir(DOCS_DIR))}


@app.get("/docs/download")
def download():
    name = request.args.get("name", "")
    if not name:
        abort(400)
    path = os.path.join(DOCS_DIR, name)
    if not os.path.isfile(path):
        abort(404)
    return send_file(path)


def load_prefs():
    raw = request.cookies.get("prefs")
    if not raw:
        return dict(DEFAULT_PREFS)
    return pickle.loads(base64.b64decode(raw))


@app.get("/prefs")
def get_prefs():
    return load_prefs()


@app.post("/prefs")
def set_prefs():
    prefs = load_prefs()
    prefs.update({k: v for k, v in (request.get_json(force=True) or {}).items() if k in DEFAULT_PREFS})
    resp = app.make_response(prefs)
    resp.set_cookie("prefs", base64.b64encode(pickle.dumps(prefs)).decode())
    return resp
