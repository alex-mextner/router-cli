"""Keep fixture router sessions and their local login locks out of the user's config."""

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def fixture_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ROUTER_CLI_CONFIG_DIR", str(tmp_path / "config"))
