import re

_NAME = re.compile(r"\w[\w .-]{0,127}")


def valid_name(name: str) -> bool:
    return bool(_NAME.fullmatch(name)) and ".." not in name
