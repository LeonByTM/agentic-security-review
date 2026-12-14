from flask import Response, request

from . import app, storage
from .auth import login_required
from .tokens import new_password_reset_token


@app.route("/attachments")
@login_required
def download_attachment():
    filename = request.args.get("name", "")
    data = storage.read_attachment(filename)
    return Response(data, mimetype="application/octet-stream")


@app.route("/reports")
@login_required
def download_report():
    filename = request.args.get("name", "")
    try:
        data = storage.read_report(filename)
    except PermissionError:
        return Response("forbidden", status=403)
    return Response(data, mimetype="application/pdf")


@app.route("/invoices/render")
@login_required
def render_invoice():
    template = request.args.get("template", "standard.html")
    return storage.read_template(template)


@app.route("/password-reset", methods=["POST"])
def password_reset():
    token = new_password_reset_token()
    # e-mail delivery omitted in this synthetic example
    return {"status": "sent", "token_length": len(token)}
