import sqlite3
from dataclasses import asdict, dataclass

from flask import g


@dataclass
class Card:
    id: int
    customer_id: int
    brand: str
    last4: str
    exp_month: int
    exp_year: int
    is_default: bool

    def public(self) -> dict:
        data = asdict(self)
        data.pop("customer_id")
        return data


class CardStore:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def get_for_user(self, customer_id: int, card_id: int) -> Card | None:
        row = self.conn.execute(
            "SELECT id, customer_id, brand, last4, exp_month, exp_year, is_default FROM cards "
            "WHERE id = ? AND customer_id = ?",
            (card_id, customer_id),
        ).fetchone()
        return Card(*row) if row else None

    def list_for_user(self, customer_id: int) -> list[Card]:
        rows = self.conn.execute(
            "SELECT id, customer_id, brand, last4, exp_month, exp_year, is_default FROM cards "
            "WHERE customer_id = ? ORDER BY id",
            (customer_id,),
        ).fetchall()
        return [Card(*r) for r in rows]

    def delete(self, card_id: int) -> None:
        self.conn.execute("DELETE FROM cards WHERE id = ?", (card_id,))
        self.conn.commit()

    def get_by_id(self, card_id: int) -> Card | None:
        row = self.conn.execute(
            "SELECT id, customer_id, brand, last4, exp_month, exp_year, is_default FROM cards WHERE id = ?",
            (card_id,),
        ).fetchone()
        return Card(*row) if row else None


def card_store() -> CardStore:
    if "card_store" not in g:
        g.card_store = CardStore(sqlite3.connect("wallet.db"))
    return g.card_store
