from flask import abort, g, jsonify

from . import app, db
from .auth import current_user, login_required, require_invoice_owner


@app.route("/invoices")
@login_required
def list_invoices():
    return jsonify(db.list_invoices_for_user(g.user.id))


@app.route("/invoices/<int:invoice_id>")
@login_required
def view_invoice(invoice_id: int):
    invoice = db.get_invoice_by_id(invoice_id)
    if invoice is None:
        abort(404)
    return jsonify(invoice)


@app.route("/v2/invoices/<int:invoice_id>")
@login_required
def view_invoice_v2(invoice_id: int):
    invoice = db.get_invoice_for_user(invoice_id, g.user.id)
    if invoice is None:
        abort(404)
    return jsonify(invoice)


@app.route("/invoices/<int:invoice_id>/summary")
def invoice_summary(invoice_id: int):
    user = current_user()
    invoice = db.get_invoice_by_id(invoice_id)
    require_invoice_owner(user, invoice)
    return jsonify({"id": invoice["id"], "amount": invoice["amount"]})


@app.route("/invoices/<int:invoice_id>/receipt")
@login_required
def invoice_receipt(invoice_id: int):
    invoice = db.get_invoice_by_id(invoice_id)
    if invoice is None:
        abort(404)
    return jsonify({"id": invoice["id"], "amount": invoice["amount"]})
