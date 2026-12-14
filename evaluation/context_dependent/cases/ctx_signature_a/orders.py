ORDERS = {}


def apply_partner_update(payload):
    order_id = str(payload.get("order_id", ""))
    ORDERS.setdefault(order_id, {})["status"] = payload.get("status", "unknown")
    ORDERS[order_id]["refund"] = payload.get("refund_amount", 0)
