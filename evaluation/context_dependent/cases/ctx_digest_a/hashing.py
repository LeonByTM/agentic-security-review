import hashlib
import os


def make_salt():
    return os.urandom(8).hex()


def digest(salt, value):
    return hashlib.md5((salt + value).encode()).hexdigest()
