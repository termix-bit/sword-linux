"""Update check / update for git checkouts (fast-forward only, never merges or discards work)."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from core import executor

GIT_ENV = {"GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C.UTF-8", "LANGUAGE": None}


@dataclass(frozen=True)
class UpdateStatus:
    state: str  # not-git | no-git | no-upstream | up-to-date | behind | ahead | diverged | dirty | error
    message: str
    branch: str = ""
    upstream: str = ""
    ahead: int = 0
    behind: int = 0


def _git(project_dir: Path, args, runner: Callable, timeout: float = 60):
    return runner(["git", "-C", str(project_dir), *args], timeout=timeout, env=GIT_ENV)


def check(project_dir, runner: Callable = executor.run, fetch: bool = True) -> UpdateStatus:
    project_dir = Path(project_dir)
    if not executor.find_executable("git"):
        return UpdateStatus("no-git", "git is not installed. Install git to use the updater.")
    inside = _git(project_dir, ["rev-parse", "--is-inside-work-tree"], runner, 10)
    if not inside.ok or "true" not in inside.output:
        return UpdateStatus("not-git", "This copy of Sword is not a git checkout; update it manually (re-download or git clone).")
    branch_result = _git(project_dir, ["rev-parse", "--abbrev-ref", "HEAD"], runner, 10)
    branch = branch_result.output.strip() if branch_result.ok else ""
    if fetch:
        fetched = _git(project_dir, ["fetch", "--quiet"], runner, 90)
        if not fetched.ok:
            detail = (fetched.output.strip().splitlines() or ["unknown error"])[-1]
            return UpdateStatus("error", f"Could not reach the remote repository: {detail}", branch)
    upstream_result = _git(project_dir, ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"], runner, 10)
    if not upstream_result.ok:
        return UpdateStatus("no-upstream", f"Branch '{branch}' has no upstream branch configured.", branch)
    upstream = upstream_result.output.strip()
    counts = _git(project_dir, ["rev-list", "--left-right", "--count", "HEAD...@{u}"], runner, 10)
    try:
        ahead, behind = (int(x) for x in counts.output.split())
    except ValueError:
        return UpdateStatus("error", "Could not compare with the upstream branch.", branch, upstream)
    if ahead and behind:
        return UpdateStatus("diverged", f"Local and remote '{upstream}' have diverged ({ahead} ahead, {behind} behind). Update manually.", branch, upstream, ahead, behind)
    if behind:
        dirty = _git(project_dir, ["status", "--porcelain", "--untracked-files=no"], runner, 10)
        if dirty.ok and dirty.output.strip():
            return UpdateStatus("dirty", f"{behind} update(s) available but you have uncommitted changes; commit or stash them first.", branch, upstream, ahead, behind)
        return UpdateStatus("behind", f"{behind} update(s) available on '{upstream}'.", branch, upstream, ahead, behind)
    if ahead:
        return UpdateStatus("ahead", f"Your branch is {ahead} commit(s) ahead of '{upstream}'; nothing to pull.", branch, upstream, ahead, behind)
    return UpdateStatus("up-to-date", "Sword is up to date.", branch, upstream)


def _requirements_hash(project_dir: Path) -> Optional[str]:
    try:
        return hashlib.sha256((project_dir / "requirements.txt").read_bytes()).hexdigest()
    except OSError:
        return None


def dependency_fingerprint(project_dir) -> str:
    """Hash the dependency definitions so updates can detect toolbox changes."""
    digest = hashlib.sha256()
    for name in ("requirements.txt", "core/tools.py", "core/dependencies.py", "core/installer.py"):
        try:
            digest.update((project_dir / name).read_bytes())
        except OSError:
            pass
    return digest.hexdigest()


def apply(project_dir, runner: Callable = executor.run) -> tuple:
    """Fast-forward the checkout. Returns (success, message)."""
    project_dir = Path(project_dir)
    status = check(project_dir, runner, fetch=False)
    if status.state != "behind":
        return False, status.message
    before = dependency_fingerprint(project_dir)
    pulled = _git(project_dir, ["pull", "--ff-only", "--quiet"], runner, 120)
    if not pulled.ok:
        return False, f"git pull failed: {(pulled.output.strip().splitlines() or ['unknown error'])[-1]}"
    message = "Sword was updated. Restart it to use the new version."
    if dependency_fingerprint(project_dir) != before:
        message += " Toolbox dependencies changed: run the installer with --repair to install new tools."
    return True, message
