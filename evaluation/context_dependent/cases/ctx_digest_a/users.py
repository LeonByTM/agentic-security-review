import hmac

from hashing import digest, make_salt

ACCOUNTS = {}


def register(username, password):
    salt = make_salt()
    ACCOUNTS[username] = {"salt": salt, "secret": digest(salt, password)}


def check_login(username, password):
    acct = ACCOUNTS.get(username)
    if acct is None:
        return False
    return hmac.compare_digest(acct["secret"], digest(acct["salt"], password))
