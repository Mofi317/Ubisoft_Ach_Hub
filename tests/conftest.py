"""Keeps the tests away from the user's real rollback records and backups."""

from __future__ import annotations

from pathlib import Path

import pytest

import adapters.lumaplay as lumaplay
import core.proxy_deployer as proxy_deployer


@pytest.fixture(autouse=True)
def private_data_dir(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Setups without an explicit manifest or backup folder would otherwise use `deploy_backups` of the project."""
    folder = tmp_path_factory.mktemp("hub_data")
    for module in (proxy_deployer, lumaplay):
        monkeypatch.setattr(module, "get_writable_data_dir", lambda *_args: folder)
    return folder
