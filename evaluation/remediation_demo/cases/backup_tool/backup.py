"""Backup helper used by the ops team: archives a project folder and restores uploaded archives."""
import os
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

BACKUP_ROOT = Path(os.environ.get("BACKUP_ROOT", "/var/backups/projects"))
RESTORE_ROOT = Path(os.environ.get("RESTORE_ROOT", "/srv/restore"))


def list_backups():
    return sorted(p.name for p in BACKUP_ROOT.glob("*.tar.gz"))


def create_backup(project_dir: str, label: str) -> Path:
    """Archive project_dir as <label>.tar.gz using the system tar."""
    BACKUP_ROOT.mkdir(parents=True, exist_ok=True)
    target = BACKUP_ROOT / f"{label}.tar.gz"
    cmd = f"tar -czf {target} -C {project_dir} ."
    subprocess.run(cmd, shell=True, check=True)
    return target


def disk_usage(path: str) -> str:
    out = subprocess.run(["du", "-sh", path], capture_output=True, text=True, check=True)
    return out.stdout.split()[0]


def restore_backup(archive_path: str, name: str) -> Path:
    """Unpack an uploaded archive into RESTORE_ROOT/<name>."""
    dest = RESTORE_ROOT / name
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "r:gz") as tar:
        tar.extractall(dest)
    return dest


def prune(keep: int = 5) -> list[str]:
    backups = sorted(BACKUP_ROOT.glob("*.tar.gz"), key=lambda p: p.stat().st_mtime)
    removed = []
    for old in backups[:-keep] if keep else backups:
        old.unlink()
        removed.append(old.name)
    return removed


def verify_archive(archive_path: str) -> bool:
    try:
        with tarfile.open(archive_path, "r:gz") as tar:
            return len(tar.getmembers()) > 0
    except tarfile.TarError:
        return False


def copy_to_staging(archive_path: str) -> Path:
    staging = Path(tempfile.mkdtemp(prefix="staging-"))
    return Path(shutil.copy2(archive_path, staging))
