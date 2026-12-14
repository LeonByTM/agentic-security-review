from dataclasses import dataclass
from datetime import datetime


class ShipmentNotFound(Exception):
    pass


@dataclass
class CurrentUser:
    id: int
    company_id: int
    email: str


class ShipmentService:
    def __init__(self, conn):
        self.conn = conn

    def create_shipment(self, current_user: CurrentUser, reference: str, destination: str) -> int:
        with self.conn.cursor() as cur:
            cur.execute(
                "INSERT INTO shipments (company_id, reference, destination, status, created_by) "
                "VALUES (%s, %s, %s, 'booked', %s) RETURNING id",
                (current_user.company_id, reference, destination, current_user.id),
            )
            shipment_id = cur.fetchone()[0]
        self.conn.commit()
        return shipment_id

    def get_tracking(self, current_user: CurrentUser, shipment_id: int) -> dict:
        with self.conn.cursor() as cur:
            cur.execute(
                "SELECT id, reference, destination, status, eta FROM shipments WHERE id = %s",
                (shipment_id,),
            )
            row = cur.fetchone()
            if row is None:
                raise ShipmentNotFound(shipment_id)
            cur.execute(
                "SELECT occurred_at, location, description FROM shipment_events "
                "WHERE shipment_id = %s ORDER BY occurred_at",
                (shipment_id,),
            )
            events = cur.fetchall()
        return {
            "id": row[0],
            "reference": row[1],
            "destination": row[2],
            "status": row[3],
            "eta": row[4].isoformat() if isinstance(row[4], datetime) else None,
            "events": [{"at": e[0].isoformat(), "location": e[1], "description": e[2]} for e in events],
        }
