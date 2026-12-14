from flask import Flask, abort, jsonify

from reports import cached_report

app = Flask(__name__)


@app.get("/reports/<name>")
def report(name):
    try:
        return jsonify(cached_report(name))
    except KeyError:
        abort(404)
