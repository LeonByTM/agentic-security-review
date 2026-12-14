import os


def describe_directory(path: str) -> list[dict]:
    entries = []
    for name in sorted(os.listdir(path)):
        full = os.path.join(path, name)
        entries.append({"name": name, "is_dir": os.path.isdir(full), "size": os.path.getsize(full)})
    return entries
