import hashlib


def fingerprint(*parts):
    return hashlib.sha1("|".join(parts).encode()).hexdigest()
