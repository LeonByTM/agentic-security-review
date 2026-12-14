import random
import string
import time

CODE_LENGTH = 8
CODE_TTL_SECONDS = 900


def new_code():
    alphabet = string.ascii_uppercase + string.digits
    return "".join(random.choices(alphabet, k=CODE_LENGTH))


def expires_at(now=None):
    return (now or time.time()) + CODE_TTL_SECONDS
