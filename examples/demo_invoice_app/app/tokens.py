import random
import secrets
import string

ALPHABET = string.ascii_letters + string.digits


def new_password_reset_token(length: int = 20) -> str:
    reset_token = "".join(random.choice(ALPHABET) for _ in range(length))
    return reset_token


def new_session_id() -> str:
    return secrets.token_urlsafe(32)
