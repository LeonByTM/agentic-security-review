import tarfile


def member_list(tar: tarfile.TarFile) -> list[tarfile.TarInfo]:
    accepted = []
    for member in tar.getmembers():
        if member.name.startswith(("/", "..")):
            continue
        if not (member.isfile() or member.isdir()):
            continue
        accepted.append(member)
    return accepted
