import random
import string
import time

RESET_CODES: dict[str, tuple[str, float]] = {}


def issue_reset_code(email: str) -> str:
    code = "".join(random.choices(string.digits, k=6))
    RESET_CODES[email] = (code, time.time() + 900)
    return code


def check_reset_code(email: str, code: str) -> bool:
    stored = RESET_CODES.get(email)
    return bool(stored and stored[0] == code and stored[1] > time.time())
