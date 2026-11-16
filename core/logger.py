"""Report files (JSON) and diagnostic logging, with credential redaction.

``save_report`` keeps its original signature; reports are written atomically with
owner-only permissions in the platform's reports directory.
"""
from __future__ import annotations

import json
import logging
import os
import re
import uuid
from datetime import datetime
from logging.handlers import RotatingFileHandler

from core import fsutil, paths

_URL_CREDENTIALS = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@")
_AUTH_HEADER = re.compile(r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:\s*[^\r\n\"']+")
_KEY_VALUE = re.compile(
    r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key)(\s*[=:]\s*)(?!\*\*\*)([^\s,;&'\"]+)"
)
_CLI_SECRET = re.compile(r"(?i)(--(?:password|passwd|pass|token|secret|api-?key|auth|cookie|proxy-auth)(?:[ =]))(\S+)")
_UNSAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]")


def redact(text) -> str:
    """Mask credentials in text destined for reports and logs."""
    text = str(text)
    text = _URL_CREDENTIALS.sub(r"\1\2:***@", text)
    text = _AUTH_HEADER.sub(lambda m: f"{m.group(1)}: ***", text)
    text = _KEY_VALUE.sub(lambda m: f"{m.group(1)}{m.group(2)}***", text)
    return _CLI_SECRET.sub(lambda m: f"{m.group(1)}***", text)


def ensure_reports_dir() -> str:
    return str(fsutil.ensure_private_dir(paths.reports_dir()))


def save_report(module_name, command, output, data=None) -> str:
    """Write a JSON report and return its file name. Credentials are redacted."""
    directory = fsutil.ensure_private_dir(paths.reports_dir())
    now = datetime.now()
    safe_module = _UNSAFE_NAME.sub("_", str(module_name))[:60] or "Report"
    filename = f"{safe_module}_{now.strftime('%Y%m%d_%H%M%S_%f')}_{uuid.uuid4().hex[:6]}.json"
    report = {
        "module": str(module_name),
        "date": now.strftime("%Y-%m-%d %H:%M:%S"),
        "command": redact(command),
        "output": redact(output),
    }
    if data is not None:
        report["data"] = data
    fsutil.atomic_write_text(directory / filename, json.dumps(report, indent=4))
    return filename


# ------------------------------------------------------------------ diagnostic logging
LEVELS = {"off": None, "error": logging.ERROR, "warning": logging.WARNING, "info": logging.INFO, "debug": logging.DEBUG}


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = ()
        return True


class PrivateRotatingFileHandler(RotatingFileHandler):
    """Rotating log file that is always created owner-only (0600)."""

    def _open(self):
        fd = os.open(self.baseFilename, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        return os.fdopen(fd, "a", encoding=self.encoding)


def get_logger() -> logging.Logger:
    return logging.getLogger("sword")


def configure_logging(level: str = "warning") -> logging.Logger:
    """(Re)configure the 'sword' logger. Never raises: logging must not break the program."""
    logger = get_logger()
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    logger.propagate = False
    numeric = LEVELS.get(level, logging.WARNING)
    if numeric is None:
        logger.setLevel(logging.CRITICAL + 10)
        logger.addHandler(logging.NullHandler())
        return logger
    logger.setLevel(numeric)
    try:
        log_path = paths.log_file()
        fsutil.ensure_private_dir(log_path.parent)
        handler = PrivateRotatingFileHandler(log_path, maxBytes=512 * 1024, backupCount=2, encoding="utf-8", delay=True)
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        handler.addFilter(RedactingFilter())
        logger.addHandler(handler)
    except (OSError, ValueError):
        logger.addHandler(logging.NullHandler())
    return logger


def read_log_tail(lines: int = 50) -> str:
    try:
        text = paths.log_file().read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return "\n".join(text.splitlines()[-lines:])


def clear_logs() -> int:
    """Delete the log file and its rotations; returns how many files were removed."""
    base = paths.log_file()
    removed = 0
    for candidate in (base, base.with_name(base.name + ".1"), base.with_name(base.name + ".2")):
        try:
            candidate.unlink()
            removed += 1
        except FileNotFoundError:
            pass
        except OSError as exc:  # report instead of pretending the logs are gone
            get_logger().warning("could not delete log file %s: %s", candidate, exc)
    return removed
