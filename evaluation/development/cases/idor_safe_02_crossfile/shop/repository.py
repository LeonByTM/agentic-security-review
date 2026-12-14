class DocumentRepository:
    def __init__(self):
        self._rows = {7: {"id": 7, "owner_id": 1, "body": "salary review"}}

    def find_by_id(self, doc_id: int) -> dict | None:
        return self._rows.get(doc_id)

    def find_for_owner(self, doc_id: int, owner_id: int) -> dict | None:
        row = self._rows.get(doc_id)
        return row if row and row["owner_id"] == owner_id else None
