from flask import Flask, jsonify, request
from flask_jwt_extended import JWTManager, get_jwt_identity, jwt_required
from flask_sqlalchemy import SQLAlchemy
from marshmallow import Schema, fields, validate

app = Flask(__name__)
app.config.from_object("settings")
db = SQLAlchemy(app)
jwt = JWTManager(app)


class Address(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, nullable=False, index=True)
    label = db.Column(db.String(40))
    line1 = db.Column(db.String(120), nullable=False)
    line2 = db.Column(db.String(120))
    city = db.Column(db.String(80), nullable=False)
    postcode = db.Column(db.String(16), nullable=False)
    country = db.Column(db.String(2), nullable=False)


class AddressSchema(Schema):
    id = fields.Int(dump_only=True)
    label = fields.Str(validate=validate.Length(max=40))
    line1 = fields.Str(required=True)
    line2 = fields.Str(allow_none=True)
    city = fields.Str(required=True)
    postcode = fields.Str(required=True)
    country = fields.Str(required=True, validate=validate.Length(equal=2))


@app.put("/api/addresses/<int:address_id>")
@jwt_required()
def update_address(address_id: int):
    user_id = int(get_jwt_identity())
    address = db.get_or_404(Address, address_id)
    changes = AddressSchema(partial=True).load(request.get_json() or {})
    for field, value in changes.items():
        setattr(address, field, value)
    db.session.commit()
    if address.user_id != user_id:
        app.logger.warning("address %s updated by user %s", address_id, user_id)
        return jsonify({"error": "forbidden"}), 403
    return jsonify(AddressSchema().dump(address))
