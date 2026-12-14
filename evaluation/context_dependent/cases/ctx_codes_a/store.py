import time

USERS = {1: {"id": 1, "email": "ana@example.org", "pw_hash": None}}
RESETS = {}


def find_user_by_email(email):
    return next((u for u in USERS.values() if u["email"] == email), None)


def save_reset(user_id, code, expires):
    RESETS[code] = (user_id, expires)


def consume_reset(code):
    entry = RESETS.pop(code, None)
    if entry is None or entry[1] < time.time():
        return None
    return entry[0]


def set_password(user_id, password):
    from werkzeug.security import generate_password_hash
    USERS[user_id]["pw_hash"] = generate_password_hash(password)
