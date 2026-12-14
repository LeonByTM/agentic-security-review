from flask import Flask, jsonify, request
from flask_login import current_user, login_required

from library import add_document

app = Flask(__name__)


@app.post("/documents")
@login_required
def upload():
    text = request.get_data(as_text=True)
    doc_id, duplicate = add_document(current_user.id, text)
    return jsonify({"id": doc_id, "duplicate": duplicate}), 200 if duplicate else 201
