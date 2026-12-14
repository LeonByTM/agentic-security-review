import hmac

from werkzeug.security import check_password_hash

HASHES = {}


def verify(username, password):
    stored = HASHES.get(username)
    if stored is None:
        hmac.compare_digest("x", "y")
        return False
    return check_password_hash(stored, password)
