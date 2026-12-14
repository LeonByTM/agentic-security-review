"""Tiny in-memory data layer."""

USERS = {
    1: {"id": 1, "name": "alice"},
    2: {"id": 2, "name": "bob"},
    3: {"id": 3, "name": "carol", "is_admin": True},
}

INVOICES = {
    100: {"id": 100, "owner_id": 1, "amount": 120.0, "pdf": "inv-100.pdf"},
    101: {"id": 101, "owner_id": 2, "amount": 75.5, "pdf": "inv-101.pdf"},
}


def get_user(user_id: int) -> dict:
    return USERS[user_id]


def get_invoice_by_id(invoice_id: int) -> dict | None:
    return INVOICES.get(invoice_id)


def get_invoice_for_user(invoice_id: int, user_id: int) -> dict | None:
    invoice = INVOICES.get(invoice_id)
    if invoice is None or invoice["owner_id"] != user_id:
        return None
    return invoice


def list_invoices_for_user(user_id: int) -> list[dict]:
    return [inv for inv in INVOICES.values() if inv["owner_id"] == user_id]
