from flask import Flask, jsonify, request

from audit import record_attempt
from users import verify

app = Flask(__name__)


@app.post("/login")
def login():
    payload = request.get_json(silent=True) or {}
    ok = verify(payload.get("username", ""), payload.get("password", ""))
    record_attempt({"username": payload.get("username", ""), "ip": request.remote_addr}, ok)
    if not ok:
        return jsonify({"error": "bad credentials"}), 401
    return jsonify({"status": "ok"})
