from flask import Flask, jsonify, request

from codes import expires_at, new_code
from store import find_user_by_email, save_reset

app = Flask(__name__)


@app.post("/account/reset")
def start_reset():
    email = (request.get_json(silent=True) or {}).get("email", "")
    user = find_user_by_email(email)
    if user is not None:
        code = new_code()
        save_reset(user["id"], code, expires_at())
        send_mail(user["email"], f"Your reset code: {code}")
    return jsonify({"status": "sent"})


@app.post("/account/reset/confirm")
def confirm_reset():
    data = request.get_json(silent=True) or {}
    from store import consume_reset, set_password
    user_id = consume_reset(data.get("code", ""))
    if user_id is None:
        return jsonify({"error": "invalid code"}), 400
    set_password(user_id, data.get("password", ""))
    return jsonify({"status": "updated"})


def send_mail(to, body):
    print(f"mail to {to}: {len(body)} bytes")
