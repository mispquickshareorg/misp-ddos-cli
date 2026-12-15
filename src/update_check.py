"""
Update Check Module

Check-only: reports whether the local checkout is behind origin/main.
Never pulls or modifies the working tree. Any problem (no git, not a
repository, no network, no origin/main, timeout) results in a quiet skip.
Git never gets a terminal or stdin, so it cannot wait on a credential or
passphrase prompt.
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
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_SSH_COMMAND": "ssh -o BatchMode=yes -o ConnectTimeout=5",
        "GCM_INTERACTIVE": "never",
        "GIT_HTTP_LOW_SPEED_LIMIT": "1000",
        "GIT_HTTP_LOW_SPEED_TIME": "5",
    }

    def git(*args: str) -> "subprocess.CompletedProcess":
        return subprocess.run(
            ["git", *args],
            cwd=repo_dir,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )

    def same_dir(a: str, b: Path) -> bool:
        return os.path.normcase(str(Path(a).resolve())) == os.path.normcase(str(Path(b).resolve()))

    try:
        top = git("rev-parse", "--show-toplevel")
        if top.returncode != 0:
            return _skipped("not a git repository")
        if not same_dir(top.stdout.strip(), repo_dir):
            return _skipped("not the tool's own git checkout")
        # No pipes for fetch: on timeout nothing can keep the call waiting
        # on output held open by git's helper processes.
        fetch = subprocess.run(
            ["git", "fetch", "origin"],
            cwd=repo_dir,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            env=env,
        )
        if fetch.returncode != 0:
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
