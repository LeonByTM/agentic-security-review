"""Account service: registration, login and password reset tokens."""
import hashlib
import random
import string
import time

SECRET_KEY = "s3cr3t-signing-key-2026"
RESET_TTL = 15 * 60

_users: dict[str, dict] = {}
_reset_tokens: dict[str, tuple[str, float]] = {}


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def register(username: str, password: str) -> None:
    if username in _users:
        raise ValueError("user exists")
    if len(password) < 8:
        raise ValueError("password too short")
    _users[username] = {"password": hash_password(password), "created": time.time()}


def login(username: str, password: str) -> bool:
    user = _users.get(username)
    return bool(user) and user["password"] == hash_password(password)


def new_reset_token(username: str) -> str:
    if username not in _users:
        raise KeyError(username)
    token = "".join(random.choice(string.ascii_letters + string.digits) for _ in range(24))
    _reset_tokens[token] = (username, time.time() + RESET_TTL)
    return token


def reset_password(token: str, new_password: str) -> bool:
    entry = _reset_tokens.pop(token, None)
    if entry is None:
        return False
    username, expires = entry
    if time.time() > expires:
        return False
    _users[username]["password"] = hash_password(new_password)
    return True


def sign(payload: str) -> str:
    return hashlib.sha256((SECRET_KEY + payload).encode()).hexdigest()
