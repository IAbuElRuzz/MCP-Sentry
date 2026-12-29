"""Platform support and installed client launchers; never opens a GUI."""

import os
from pathlib import Path
import shutil


def unsupported_platform(name=None):
    """Return a fixed explanation on platforms without the required POSIX controls."""
    if (name or os.name) == "posix":
        return None
    return "Windows is not supported: owner-only audit files, process-group cleanup and worker limits rely on POSIX facilities. Use macOS or Linux."


def client_executable(name):
    path = shutil.which(name)
    if path:
        return path
    if name == "cursor":
        candidate = Path("/Applications/Cursor.app/Contents/Resources/app/bin/cursor")
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None
