from flask import Flask, jsonify, request

from orders import apply_partner_update
from signing import is_authentic

app = Flask(__name__)


@app.post("/partner/orders")
def partner_update():
    body = request.get_data(as_text=True)
    stamp = request.headers.get("X-Timestamp", "")
    claimed = request.headers.get("X-Signature", "")
    if not is_authentic(body, stamp, claimed):
        return jsonify({"error": "bad signature"}), 403
    apply_partner_update(request.get_json())
    return jsonify({"status": "applied"})
