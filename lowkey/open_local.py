"""Small, shell-safe helpers for opening generated local HTML files."""
from __future__ import annotations

import shlex
import sys
import webbrowser
from pathlib import Path


def open_html_file(path: str | Path) -> bool:
    """Ask the desktop's registered browser to open a local HTML file."""
    try:
        uri = Path(path).expanduser().resolve().as_uri()
        return bool(webbrowser.open(uri, new=2))
    except (OSError, RuntimeError, TypeError, ValueError):
        return False


def html_open_command(path: str | Path) -> str:
    """Return a copy-ready manual opener with the file path shell-quoted."""
    absolute = Path(path).expanduser().resolve()
    if sys.platform == "darwin":
        return "open " + shlex.quote(str(absolute))
    if sys.platform.startswith("win"):
        # `start` is a cmd.exe builtin; the empty title avoids treating the
        # first quoted path as a window title.
        return 'start "" ' + shlex.quote(str(absolute))
    return "xdg-open " + shlex.quote(str(absolute))
