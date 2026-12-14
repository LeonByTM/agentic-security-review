import hashlib
import hmac
import os

SHARED_KEY = os.environ.get("PARTNER_KEY", "")


def fingerprint(*parts):
    return hashlib.sha1("|".join(parts).encode()).hexdigest()


def is_authentic(body, timestamp, claimed):
    expected = fingerprint(SHARED_KEY, timestamp, body)
    return hmac.compare_digest(expected, claimed)
