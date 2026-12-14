from flask import Blueprint, abort, g, jsonify

from .context import db_session, tenant_required
from .repositories.contracts import ContractRepository

bp = Blueprint("contracts", __name__, url_prefix="/contracts")


def _serialize(contract):
    return {
        "id": contract.id,
        "title": contract.title,
        "counterparty": contract.counterparty,
        "value": str(contract.value),
        "ends_on": contract.ends_on.isoformat() if contract.ends_on else None,
    }


@bp.get("/<int:contract_id>")
@tenant_required
def show_contract(contract_id: int):
    contract = ContractRepository(db_session(), g.tenant_id).get(contract_id)
    if contract is None:
        abort(404)
    return jsonify(_serialize(contract))
