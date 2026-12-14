import logging

log = logging.getLogger("auth")


def record_attempt(payload, ok):
    log.info("login attempt ok=%s payload=%s", ok, payload)
