from flask import Flask, abort, jsonify, session

app = Flask(__name__)
ORDERS = {1: {"id": 1, "owner": 10, "total": 30}, 2: {"id": 2, "owner": 11, "total": 99}}


def logged_in_user_id() -> int:
    uid = session.get("uid")
    if uid is None:
        abort(401)
    return uid


@app.get("/orders/<int:order_id>")
def get_order(order_id: int):
    uid = logged_in_user_id()
    order = ORDERS.get(order_id)
    if order is None or order["owner"] != uid:
        abort(404)
    return jsonify(order)
