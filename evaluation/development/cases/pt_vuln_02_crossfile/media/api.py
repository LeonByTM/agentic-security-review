from flask import Flask, request

from .files import load_image

app = Flask(__name__)


@app.route("/images")
def image():
    requested = request.args["path"]
    return load_image(requested), 200, {"Content-Type": "image/png"}
