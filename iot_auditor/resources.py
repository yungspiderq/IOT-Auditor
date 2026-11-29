"""Helpers for locating bundled package data.

``data/`` and ``templates/`` live inside the ``iot_auditor`` package and are
declared as package data in ``pyproject.toml``.  Using ``importlib.resources``
means the same code works from a source checkout and from a pipx-installed
wheel on Windows and Linux.
"""

import json
import os
from importlib.resources import files
from pathlib import Path
from typing import Any

PACKAGE_NAME = "iot_auditor"


def resource_path(*parts: str) -> Path:
    """Return the filesystem path of a bundled resource."""
    return Path(str(files(PACKAGE_NAME).joinpath(*parts)))


def data_path(filename: str) -> Path:
    """Return the path of a file inside the bundled ``data/`` directory."""
    return resource_path("data", filename)


def load_catalog(filename: str) -> dict[str, Any]:
    """Read a bundled JSON catalog."""
    return json.loads(data_path(filename).read_text(encoding="utf-8"))


def runtime_data_dir() -> Path:
    """Locate user-writable data when running from source or an installation."""
    override = os.environ.get("IOT_AUDITOR_DATA_DIR")
    if override:
        return Path(override).expanduser().resolve()

    package_root = resource_path()
    if (package_root.parent / "pyproject.toml").is_file():
        return package_root / "data"

    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return base / "iot_auditor" / "data"


def template_path(filename: str) -> Path:
    """Return the path of a file inside the bundled ``templates/`` directory."""
    return resource_path("templates", filename)


def template_dir() -> Path:
    """Return the bundled ``templates/`` directory."""
    return resource_path("templates")
