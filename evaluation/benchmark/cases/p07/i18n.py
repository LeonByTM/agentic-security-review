import json
import os

from flask import Flask, jsonify, request

app = Flask(__name__)

LOCALE_DIR = os.path.join(os.path.dirname(__file__), "locales")
SUPPORTED_LOCALES = {"en", "de", "fr", "sq", "it", "es"}


@app.get("/i18n/messages")
def messages():
    lang = request.args.get("lang") or request.headers.get("Accept-Language", "en")[:2]
    lang = lang.lower()
    if lang not in SUPPORTED_LOCALES:
        lang = "en"
    with open(os.path.join(LOCALE_DIR, f"{lang}.json"), encoding="utf-8") as fh:
        return jsonify(json.load(fh))
