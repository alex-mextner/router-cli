"""router-cli — the home router from the command line (Ubee EVW32C, OpenWrt, Xiaomi, Huawei)."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version


def _package_version() -> str:
    try:
        return version("router-cli")
    except PackageNotFoundError:
        import tomllib
        from pathlib import Path

        manifest = Path(__file__).resolve().parents[1] / "pyproject.toml"
        with manifest.open("rb") as stream:
            declared_version: str = tomllib.load(stream)["project"]["version"]
        return declared_version


__version__ = _package_version()
