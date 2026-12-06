"""Files written on the user's behalf: private files under ~/.consentvid,
created owner-only from the first byte, and output files at paths the user
named, never written through a symlink."""

from __future__ import annotations

import contextlib
import os
import secrets
from pathlib import Path

from consentvid.errors import ConsentVidError


def secure_dir(path: Path) -> Path:
    """Create ``path`` (and parents) and make it 0700. mkdir's mode is masked
    by the umask and ignored for existing directories, hence the chmod."""
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.chmod(0o700)
    return path


def _replace_atomically(path: Path, data: bytes, mode: int) -> None:
    """Write ``data`` to an exclusively created temp file next to ``path``
    (O_EXCL|O_NOFOLLOW: never through a planted link), then rename it over
    ``path``. The rename replaces whatever entry is at ``path``, a symlink
    included, without following it, and no reader sees a half-written file."""
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if mode == 0o600:
            os.chmod(tmp, 0o600)  # in case of an odd umask on exotic filesystems
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def write_private(path: Path, data: bytes | str) -> None:
    """Write ``data`` to ``path`` with mode 0600, atomically: the bytes go to
    an exclusively created 0600 temp file in the same directory (never through
    a symlink), which then replaces ``path``. No reader ever sees a
    group/world-readable or half-written file."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    _replace_atomically(Path(path), data, 0o600)


def refuse_existing(path: Path, *, force: bool = False) -> None:
    """write_output's check alone: call it for every output before writing
    the first, so a command writes all its files or none."""
    if os.path.lexists(path) and not force:
        raise ConsentVidError(f"{path} already exists; remove it first or pass --force to replace it")


def write_output(path: Path, data: bytes | str, *, force: bool = False) -> None:
    """Write an output file the user named (a manifest, a list), atomically.

    Anything already at ``path`` (a file, or a symlink: a dataset can ship a
    link named like the output, pointing at ~/.bashrc) is refused unless
    ``force``; with ``force`` the entry itself is replaced, never the file a
    link points at. Mode 0666 less the umask, like any new file."""
    path = Path(path)
    refuse_existing(path, force=force)
    if isinstance(data, str):
        data = data.encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    _replace_atomically(path, data, 0o666)
