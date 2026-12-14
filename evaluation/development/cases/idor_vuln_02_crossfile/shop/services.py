from .repository import DocumentRepository

repo = DocumentRepository()


def load_document(doc_id: int) -> dict:
    document = repo.find_by_id(doc_id)
    if document is None:
        raise LookupError(doc_id)
    return document
