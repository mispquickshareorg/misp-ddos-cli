"""
Update Check Module

Check-only: reports whether the local checkout is behind origin/main.
Never pulls or modifies the working tree. Any problem (no git, not a
repository, no network, no origin/main, timeout) results in a quiet skip.
"""

import logging
import os
import subprocess
from pathlib import Path
from typing import NamedTuple

logger = logging.getLogger(__name__)


class UpdateStatus(NamedTuple):
    """Result of an update check. state: 'behind' | 'up_to_date' | 'skipped'."""
    state: str
    behind: int
    message: str


def _skipped(reason: str) -> UpdateStatus:
    logger.debug("Update check skipped: %s", reason)
    return UpdateStatus("skipped", 0, f"Update check skipped ({reason})")


def check_for_update(repo_dir: Path, timeout: int = 10) -> UpdateStatus:
    """
    Check whether the checkout in repo_dir is behind origin/main.

    Args:
        repo_dir: Directory of the git checkout.
        timeout: Per-git-call timeout in seconds.

    Returns:
        UpdateStatus describing the result. Never raises for git problems.
    """
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}

    def git(*args: str) -> "subprocess.CompletedProcess":
        return subprocess.run(
            ["git", *args],
            cwd=repo_dir,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )

    try:
        if git("rev-parse", "--git-dir").returncode != 0:
            return _skipped("not a git repository")
        if git("fetch", "origin").returncode != 0:
            return _skipped("fetch failed")
        result = git("rev-list", "--count", "HEAD..origin/main")
        if result.returncode != 0:
            return _skipped("origin/main not available")
        behind = int(result.stdout.strip())
    except FileNotFoundError:
        return _skipped("git not available")
    except subprocess.TimeoutExpired:
        return _skipped("timed out")
    except (subprocess.SubprocessError, OSError, ValueError) as e:
        return _skipped(str(e))

    if behind > 0:
        return UpdateStatus(
            "behind",
            behind,
            f"Update available: {behind} new commit(s) on main. "
            f"Run 'git pull' in {repo_dir} to update.",
        )
    return UpdateStatus("up_to_date", 0, "Already up to date")
