import uuid

from signing import fingerprint

DOCUMENTS = {}
BY_CONTENT = {}


def add_document(owner_id, text):
    key = (owner_id, fingerprint(str(owner_id), text))
    if key in BY_CONTENT and DOCUMENTS[BY_CONTENT[key]]["text"] == text:
        return BY_CONTENT[key], True
    doc_id = uuid.uuid4().hex
    DOCUMENTS[doc_id] = {"owner": owner_id, "text": text}
    BY_CONTENT[key] = doc_id
    return doc_id, False
