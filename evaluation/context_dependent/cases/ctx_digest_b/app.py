from flask import Flask, Response, abort, request

from assets import etag_for, load_asset

app = Flask(__name__)


@app.get("/assets/<name>")
def asset(name):
    content = load_asset(name)
    if content is None:
        abort(404)
    tag = etag_for(content)
    if request.headers.get("If-None-Match") == tag:
        return Response(status=304)
    resp = Response(content, mimetype="text/css")
    resp.headers["ETag"] = tag
    resp.headers["Cache-Control"] = "public, max-age=3600"
    return resp
