"""Where this server may write firewall data: ``OPNSENSE_BACKUP_DIR``."""

from __future__ import annotations

import os
from pathlib import Path


class BackupDirError(ValueError):
    """``OPNSENSE_BACKUP_DIR`` is unset or points inside the repository."""


def backup_dir() -> Path:
    """The resolved backup directory, which may not exist yet.

    Raises:
        BackupDirError: it is not configured, or firewall data written there
            could be committed.
    """
    target_dir = os.environ.get("OPNSENSE_BACKUP_DIR", "").strip()
    if not target_dir:
        raise BackupDirError(
            "OPNSENSE_BACKUP_DIR is not set. Point it at a directory "
            "outside the git repository to store configuration backups."
        )
    destination = Path(target_dir).expanduser().resolve()
    repo_root = Path(__file__).resolve().parents[2]
    if destination == repo_root or repo_root in destination.parents:
        raise BackupDirError(
            f"Refusing to write a firewall configuration inside the "
            f"repository ({destination}). Choose a path outside it."
        )
    return destination
