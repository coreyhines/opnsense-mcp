"""Fixtures for every test."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def no_backup_directory(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep tests out of a real backup directory; those that need one set it."""
    monkeypatch.delenv("OPNSENSE_BACKUP_DIR", raising=False)
