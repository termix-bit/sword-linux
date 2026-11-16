"""Small filesystem helpers: private directories, atomic writes, path containment."""
from __future__ import annotations

import contextlib
import logging
import os
import tempfile
from pathlib import Path
from typing import Union

PathLike = Union[str, "os.PathLike[str]"]


def ensure_private_dir(path: PathLike, mode: int = 0o700) -> Path:
    """Create *path* (and parents) and tighten it to *mode* if we own it."""
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True, mode=mode)
    try:
        st = p.stat()
        if st.st_uid == os.getuid() and (st.st_mode & 0o077):
            os.chmod(p, mode)
    except (OSError, AttributeError) as exc:  # not fatal, but a private directory that stays open must be visible
        logging.getLogger("sword").warning("could not restrict permissions of %s: %s", p, exc)
    return p


def atomic_write_text(path: PathLike, text: str, mode: int = 0o600, encoding: str = "utf-8") -> Path:
    """Write *text* to *path* atomically with restrictive permissions (UTF-8)."""
    target = Path(path)
    fd, tmp = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding=encoding) as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    return target


def is_within(base: PathLike, candidate: PathLike) -> bool:
    """True when *candidate* resolves to a location inside *base* (symlinks resolved)."""
    try:
        base_resolved = Path(base).resolve()
        cand_resolved = Path(candidate).resolve()
    except (OSError, RuntimeError, ValueError):
        return False
    return cand_resolved == base_resolved or base_resolved in cand_resolved.parents


def safe_child(base: PathLike, name: str) -> Path:
    """Return base/name, refusing names that could leave *base* (separators, '..', symlinks out)."""
    if not isinstance(name, str) or not name or name in (".", ".."):
        raise ValueError("Invalid file name")
    if "/" in name or "\\" in name or "\0" in name:
        raise ValueError("Invalid file name")
    base_resolved = Path(base).resolve()
    resolved = (base_resolved / name).resolve()
    if resolved.parent != base_resolved:
        raise ValueError("Path escapes its directory")
    return resolved
