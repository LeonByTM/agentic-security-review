from flask import Flask, jsonify, request, session

from users import check_login, register

app = Flask(__name__)
app.secret_key = __import__("os").environ["APP_SECRET"]


@app.post("/signup")
def signup():
    data = request.get_json(silent=True) or {}
    register(data.get("username", ""), data.get("password", ""))
    return jsonify({"status": "created"}), 201


@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    if not check_login(data.get("username", ""), data.get("password", "")):
        return jsonify({"error": "bad credentials"}), 401
    session["user"] = data["username"]
    return jsonify({"status": "ok"})
