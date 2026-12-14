from pathlib import Path


class MemberRejected(ValueError):
    pass


def member_target(dest: Path, member_name: str) -> Path:
    root = dest.resolve()
    target = (root / member_name).resolve()
    if target == root or not target.is_relative_to(root):
        raise MemberRejected(member_name)
    return target
