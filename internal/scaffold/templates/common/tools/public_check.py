"""Refuses things that must not reach a public repository.

usage: python3 -I tools/public_check.py              every tracked file (index content)
       python3 -I tools/public_check.py --staged     files changed in the index (the pre-commit hook)
       python3 -I tools/public_check.py --history    every blob and commit message on every ref
       python3 -I tools/public_check.py --dir PATH   a folder outside this repository, before importing it
       --repo PATH                                   run the git modes on another repository

Looks for game and compiler files, other binaries, disassembly listings, credentials and private
network names or home paths. Add private patterns, one regular expression per line, to
.public-check-local in this repository. Git ignores that file: the names in it stay private.

Exit 0: clean. Exit 1: findings. Exit 2: could not check, or checked nothing.
It is a safety net, not proof. Read what you publish."""
import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
BAD_EXT = set("exe dll obj lib res tds map ilc ild ilf ils csm wgt iso bin cue img mdf mds nrg "
              "zip 7z rar cab gpr gzf gdt i64 idb pem pfx p12 key".split())
MAGIC = [(b"MZ", "DOS or Windows executable"), (b"PK\x03\x04", "zip archive"),
         (b"7z\xbc\xaf\x27\x1c", "7z archive"), (b"MSCF", "cabinet archive"), (b"Rar!", "rar archive")]
SECRETS = [
    ("private key", r"-----BEGIN [A-Z ]*PRIVATE KEY"),
    ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})"),
    ("API key", r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{30,}"),
    ("AWS key", r"\bAKIA[0-9A-Z]{16}\b"),
    ("password in URL", r"[a-z][a-z0-9+.-]*://[^\s/:@<>$]+:[^\s/@<>$]+@"),
    ("credential assignment",
     r"(?i)\b(?:password|passwd|secret|api_?key|access_?token|auth_?token)\b[\"']?\s*[:=]\s*[\"'][^\"'\s<>$]{8,}[\"']"),
    ("private IP address",
     r"(?<![\d.])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?![\d.])"),
    ("home folder path", r"(?:/home/|/Users/|[A-Za-z]:\\{1,2}Users\\{1,2})[A-Za-z0-9_][\w.-]*"),
]
LISTING = re.compile(r"^\s*(?:[.\w]+:)?(?:0x)?[0-9A-Fa-f]{6,8}:?\s+(?:[0-9A-Fa-f]{2}\s+){2,}", re.M)
LISTING_LINES = 10


def rules():
    out = [(n, re.compile(p)) for n, p in SECRETS]
    f = ROOT / ".public-check-local"
    if f.exists():
        for line in f.read_text().splitlines():
            if line.strip() and not line.startswith("#"):
                out.append(("private pattern", re.compile(line.strip(), re.I)))
    return out


def text_findings(text, rule_list):
    """Names the rule and the line. Never prints the matched text, because logs may be public."""
    for name, rx in rule_list:
        m = rx.search(text)
        if m:
            yield "%s, line %d" % (name, text.count("\n", 0, m.start()) + 1)
    n = len(LISTING.findall(text))
    if n >= LISTING_LINES:
        yield "looks like a disassembly or hex listing (%d lines)" % n


def target_hashes():
    """The SHA-256 of the game's files, which must never be committed: target.json's, and those in
    .reddington/scaffold.toml (`sha256`, one or a list). Empty when neither says."""
    out = set()
    t = ROOT / "target.json"
    if t.is_file():
        out.add(json.loads(t.read_text())["sha256"].lower())
    rec = ROOT / ".reddington" / "scaffold.toml"
    if rec.is_file():
        import tomllib  # Python 3.11 and later
        value = tomllib.loads(rec.read_text(encoding="utf-8")).get("sha256", [])
        out.update(v.lower() for v in ([value] if isinstance(value, str) else value) if v)
    return out


def findings(path, data, rule_list, target_shas):
    if hashlib.sha256(data).hexdigest() in target_shas:
        yield "this is the original exe"
        return
    ext = path.rsplit(".", 1)[-1].lower() if "." in os.path.basename(path) else ""
    if ext in BAD_EXT:
        yield "file type .%s" % ext
    for magic, what in MAGIC:
        if data.startswith(magic) and b"\0" in data[:512]:
            yield what
            return
    if data[0x8001:0x8006] == b"CD001":
        yield "ISO disc image"
        return
    if b"\0" in data[:8192]:
        yield "binary file"
        return
    yield from text_findings(data.decode("utf-8", "replace"), rule_list)


def git(repo, *args, stdin=None):
    p = subprocess.run(["git", "-C", str(repo), *args], input=stdin, capture_output=True)
    if p.returncode:
        print("cannot check: git %s: %s" % (args[0], p.stderr.decode(errors="replace").strip()), file=sys.stderr)
        sys.exit(2)
    return p.stdout


def cat(repo, sha):
    return git(repo, "cat-file", "blob", sha)


def from_index(repo, staged):
    only = None
    if staged:
        only = set(git(repo, "diff", "--cached", "--name-only", "--no-renames", "--diff-filter=ACMT", "-z").split(b"\0"))
    for rec in git(repo, "ls-files", "-s", "-z").split(b"\0"):
        if not rec:
            continue
        meta, path = rec.split(b"\t", 1)
        mode, sha, _ = meta.decode().split()
        if mode != "160000" and (only is None or path in only):
            yield path.decode(errors="replace"), cat(repo, sha)


def from_history(repo):
    lines = git(repo, "rev-list", "--objects", "--all").decode(errors="replace").splitlines()
    pairs = [ln.split(" ", 1) for ln in lines if " " in ln]
    kinds = git(repo, "cat-file", "--batch-check=%(objecttype)",
                stdin="".join(p[0] + "\n" for p in pairs).encode()).decode().split()
    for (sha, path), kind in zip(pairs, kinds):
        if kind == "blob":
            yield "%s [%s]" % (path, sha[:10]), path, cat(repo, sha)


def from_dir(top):
    for base, dirs, names in os.walk(top):
        dirs[:] = [d for d in dirs if d != ".git"]
        for n in names:
            p = pathlib.Path(base, n)
            if p.is_file() and not p.is_symlink():
                yield str(p.relative_to(top)), p.read_bytes()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--staged", action="store_true")
    g.add_argument("--history", action="store_true")
    g.add_argument("--dir", type=pathlib.Path)
    ap.add_argument("--repo", type=pathlib.Path, default=ROOT)
    a = ap.parse_args()
    rule_list = rules()
    target = target_hashes()
    if a.dir and not a.dir.is_dir():
        print("cannot check: no folder %s" % a.dir, file=sys.stderr)
        sys.exit(2)
    if a.history:
        items = from_history(a.repo)
    else:
        items = ((p, p, d) for p, d in (from_dir(a.dir) if a.dir else from_index(a.repo, a.staged)))
    count = bad = 0
    for label, path, data in items:
        count += 1
        for f in findings(path, data, rule_list, target):
            bad += 1
            print("%s: %s" % (label, f))
    if a.history:
        for rec in git(a.repo, "log", "--all", "--format=%h%x00%B%x01").decode(errors="replace").split("\x01"):
            if "\0" in rec:
                sha, body = rec.strip("\n").split("\0", 1)
                for f in text_findings(body, rule_list):
                    bad += 1
                    print("commit message %s: %s" % (sha, f))
        who = sorted(set(git(a.repo, "log", "--all", "--format=%an <%ae>%n%cn <%ce>").decode(errors="replace").splitlines()))
        print("names and addresses in the history (publishing makes these public):")
        for w in who:
            print("  " + w)
    print("checked %d files, %d findings" % (count, bad))
    if not count and not a.staged:
        print("cannot check: nothing was checked", file=sys.stderr)
        sys.exit(2)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
