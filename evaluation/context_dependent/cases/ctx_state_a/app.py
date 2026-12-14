from flask import Flask, jsonify, make_response, request

from state import dump_state, load_state

app = Flask(__name__)


@app.post("/cart/add")
def add_item():
    cart = load_state(request.cookies["cart"]) if "cart" in request.cookies else {"items": []}
    item = (request.get_json(silent=True) or {}).get("sku", "")
    cart["items"].append(item)
    resp = make_response(jsonify({"count": len(cart["items"])}))
    resp.set_cookie("cart", dump_state(cart), httponly=True)
    return resp


@app.get("/cart")
def show_cart():
    cart = load_state(request.cookies.get("cart", dump_state({"items": []})))
    return jsonify(cart)
