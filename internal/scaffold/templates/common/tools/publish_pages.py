"""Publish the static progress site to the gh-pages branch, with plain git and no third-party code.

usage: python3 -I tools/publish_pages.py [--site site] [--remote URL_OR_PATH] [--branch gh-pages] [--push]

Only the contents of the site folder are published, plus an empty `.nojekyll` marker. Without --push nothing leaves this
machine: the tool says what it would publish and stops. A site that holds a game, compiler or archive file type, or any
file over 1 MiB, is refused before anything is staged, so a stray file cannot reach a public branch.

Exit codes: 0 published, or nothing to publish; 3 a refused file, a missing site folder or a git failure.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Optional

ROOT = Path(__file__).resolve().parent.parent
FORBIDDEN_SUFFIXES = {".exe", ".dll", ".obj", ".lib", ".iso", ".zip", ".bin", ".img", ".cue", ".res", ".map", ".tds"}
MAX_FILE_BYTES = 1024 * 1024
DEFAULT_MESSAGE = "chore: update progress data"


class PublishError(Exception):
    """A refusal or a git failure; the message says what to fix."""


def site_files(site: Path) -> List[Path]:
    """List every file of the site, sorted, or raise PublishError when the folder is missing or holds a refused file."""
    if not site.is_dir():
        raise PublishError(f"the site folder {site} does not exist")
    files = sorted(p for p in site.rglob("*") if p.is_file())
    refused = []
    for path in files:
        rel = path.relative_to(site).as_posix()
        if path.suffix.lower() in FORBIDDEN_SUFFIXES:
            refused.append(f"{rel} (a {path.suffix.lower()} file must never be published)")
        elif path.stat().st_size > MAX_FILE_BYTES:
            refused.append(f"{rel} (over {MAX_FILE_BYTES} bytes)")
        elif ".git" in path.relative_to(site).parts:
            refused.append(f"{rel} (inside a .git folder)")
    if refused:
        raise PublishError("refused: " + "; ".join(refused))
    return files


def _git(work: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    done = subprocess.run(["git", "-C", str(work), *args], capture_output=True, text=True)
    if check and done.returncode != 0:
        raise PublishError(f"git {' '.join(args)} failed: {(done.stderr or done.stdout).strip()}")
    return done


def _remote_has_branch(remote: str, branch: str) -> bool:
    done = subprocess.run(["git", "ls-remote", "--exit-code", "--heads", remote, branch],
                          capture_output=True, text=True)
    return done.returncode == 0


def _default_remote(repo: Path) -> str:
    done = subprocess.run(["git", "-C", str(repo), "remote", "get-url", "origin"], capture_output=True, text=True)
    if done.returncode != 0:
        raise PublishError("no --remote given and this repository has no `origin`")
    return done.stdout.strip()


def source_identity(repo: Path) -> tuple:
    """The (name, email) git resolves for the source repository. Refuses when either is missing, so a commit is
    never made under some other identity (a public branch must not carry a personal address)."""
    values = []
    for key in ("user.name", "user.email"):
        done = subprocess.run(["git", "-C", str(repo), "config", key], capture_output=True, text=True)
        values.append(done.stdout.strip())
    if not all(values):
        raise PublishError(f"the source repository {repo} has no git identity (user.name and user.email) configured")
    return values[0], values[1]


def publish(site: Path, remote: str, repo: Path = ROOT, branch: str = "gh-pages", message: str = DEFAULT_MESSAGE,
            push: bool = False) -> str:
    """Stage the site on the branch and, with `push`, commit and push it. Returns a one-line report."""
    files = site_files(site)
    name, email = source_identity(repo)
    with tempfile.TemporaryDirectory(prefix="pages-") as tmp:
        work = Path(tmp) / "work"
        if _remote_has_branch(remote, branch):
            done = subprocess.run(["git", "clone", "--quiet", "--single-branch", "--branch", branch, remote, str(work)],
                                  capture_output=True, text=True)
            if done.returncode != 0:
                raise PublishError(f"clone of {branch} failed: {done.stderr.strip()}")
        else:
            work.mkdir()
            _git(work, "init", "-q")
            _git(work, "checkout", "-q", "--orphan", branch)
            _git(work, "remote", "add", "origin", remote)
        for child in work.iterdir():
            if child.name != ".git":
                shutil.rmtree(child) if child.is_dir() else child.unlink()
        for path in files:
            target = work / path.relative_to(site)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
        (work / ".nojekyll").write_text("", encoding="utf-8")
        _git(work, "add", "-A")
        if not _git(work, "status", "--porcelain").stdout.strip():
            return "up to date: nothing to publish"
        changed = len(_git(work, "diff", "--cached", "--name-only").stdout.split())
        if not push:
            return f"would publish {changed} changed file(s) to {branch} (use --push to publish)"
        _git(work, "config", "user.name", name)
        _git(work, "config", "user.email", email)
        _git(work, "commit", "-q", "-m", message)
        _git(work, "push", "-q", "origin", f"HEAD:{branch}")
        head = _git(work, "rev-parse", "--short", "HEAD").stdout.strip()
        return f"published {changed} changed file(s) to {branch} at {head}"


def main(argv: Optional[List[str]] = None) -> int:
    """Command line entry point. Returns the process exit code."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--site", type=Path, default=ROOT / "site")
    parser.add_argument("--repo", type=Path, default=ROOT,
                        help="source repository: its remote and git identity are used")
    parser.add_argument("--remote", default=None, help="URL or path of the repository (default: this repo's origin)")
    parser.add_argument("--branch", default="gh-pages")
    parser.add_argument("--message", default=DEFAULT_MESSAGE)
    parser.add_argument("--push", action="store_true", help="commit and push; without it nothing leaves this machine")
    args = parser.parse_args(argv)
    try:
        remote = args.remote or _default_remote(args.repo)
        print(publish(args.site, remote, args.repo, args.branch, args.message, args.push))
    except PublishError as err:
        print(f"publish_pages: {err}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
