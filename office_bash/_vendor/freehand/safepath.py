# Vendored from microsoft/FreeHand@6c7f58f, MIT (check_within, OutsideRoot and its helper _is_link only)
"""Removing what Freehand manages, and only that: a path is taken apart from a trusted root one name at a time, and
no symbolic link (or Windows reparse point) on the way is followed. Standard library only."""
from __future__ import annotations

import os
import stat
from pathlib import Path


class OutsideRoot(OSError):
    """The path is not, without following links, a real entry under its root."""


def _is_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_reparse_tag", 0))


def check_within(root: Path, path: Path, *, allow_root: bool = False) -> Path:
    """*path* when it lies under *root* through real directories only (neither *root* nor any folder between them is a
    link). The last name itself may be anything; it is not followed. Raises OutsideRoot otherwise."""
    given = Path(os.path.abspath(root))
    try:
        relative = Path(os.path.abspath(path)).relative_to(given)
    except ValueError:
        raise OutsideRoot(f"{path} is outside {root}") from None
    if not relative.parts and not allow_root:
        raise OutsideRoot(f"{path} is the root itself")
    if any(part in ("..", "") for part in relative.parts):
        raise OutsideRoot(f"{path} is not a plain path under {root}")
    # The root is the person's choice (a folder opened through a link is fine): it is resolved once, and everything
    # below it is checked without following anything.
    root = Path(os.path.realpath(given))
    if not root.is_dir():
        raise OutsideRoot(f"{root} is not a directory")
    current = root
    for part in relative.parts[:-1]:
        current = current / part
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            break                                    # nothing further down exists yet, so nothing there is a link
        if _is_link(info) or not stat.S_ISDIR(info.st_mode):
            raise OutsideRoot(f"{current} is a link or not a directory")
    return root.joinpath(*relative.parts)
