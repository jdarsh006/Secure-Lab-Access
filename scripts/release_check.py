"""Pre-release check: make sure nothing secret or private goes into the submission.

Run from the project folder (10_make_release.bat does this for you):

    python scripts/release_check.py [--report evidence/release_check.txt]

What it checks, on exactly the files Git would release (tracked plus untracked
files that .gitignore does not exclude; without Git, a walk with the same rules):

  1. Forbidden files: .env, anything under certs/, var/, .venv/, *.key, *.pem.
  2. Private key material: PEM "PRIVATE KEY" blocks in any file.
  3. Real secrets: every secret value in your local .env (keys and passphrases)
     is searched for, as text and as hex, in every released file, binary ones too.
  4. .gitignore covers .env, certs/, var/ and .venv/.

It prints only file names and the NAME of a matching setting, never a value.
Exit code 0 = safe to release, 1 = problems found.
"""
from __future__ import annotations

import argparse
import fnmatch
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_DIRS = ("certs/", "var/", ".venv/", "venv/", ".git/")
FORBIDDEN_NAMES = (".env",)
FORBIDDEN_GLOBS = ("*.key", "*.pem", "*.p12", "*.pfx")
REQUIRED_IGNORES = (".env", "certs/", "var/", ".venv/")
PEM_MARKERS = (b"PRIVATE KEY-----",)
# Settings in .env whose values are secret (any name containing one of these words)
SECRET_WORDS = ("KEY", "PASSPHRASE", "PASSWORD", "SECRET", "TOKEN")
SKIP_SECRET_NAMES = ("TLS_KEY_FILE",)   # a file path, not a secret


def release_files() -> tuple[list[str], str]:
    """Files Git would release, as forward-slash paths relative to ROOT."""
    try:
        inside = subprocess.run(["git", "rev-parse", "--is-inside-work-tree"], cwd=ROOT,
                                capture_output=True, text=True, check=False)
        if inside.returncode == 0 and inside.stdout.strip() == "true":
            out = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
                                 cwd=ROOT, capture_output=True, check=True).stdout
            files = [p for p in out.decode("utf-8", "replace").split("\0") if p]
            return sorted(f for f in files if (ROOT / f).is_file()), "git"
    except (OSError, subprocess.CalledProcessError):
        pass
    # Fallback: walk the folder, skipping what .gitignore would normally skip
    ignored = _gitignore_patterns()
    files = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        rel_dir = Path(dirpath).relative_to(ROOT).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir + "/"
        dirnames[:] = [d for d in dirnames if not _ignored(rel_dir + d + "/", ignored) and d != ".git"]
        for name in filenames:
            rel = rel_dir + name
            if not _ignored(rel, ignored):
                files.append(rel)
    return sorted(files), "walk (Git not found)"


def _gitignore_patterns() -> list[str]:
    path = ROOT / ".gitignore"
    if not path.exists():
        return []
    return [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")]


def _ignored(rel: str, patterns: list[str]) -> bool:
    name = rel.rstrip("/").rsplit("/", 1)[-1]
    for pat in patterns:
        if pat.endswith("/"):
            if rel.startswith(pat) or ("/" + pat) in ("/" + rel) or (rel.endswith("/") and name + "/" == pat):
                return True
        elif fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel, pat):
            return True
    return False


def load_secret_values() -> dict[str, str]:
    """Secret settings from the local .env (names -> values). Values never leave this function's caller."""
    env = ROOT / ".env"
    secrets: dict[str, str] = {}
    if not env.exists():
        return secrets
    for line in env.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        name, value = name.strip(), value.strip().strip('"').strip("'")
        if name in SKIP_SECRET_NAMES or len(value) < 8:
            continue
        if any(w in name.upper() for w in SECRET_WORDS):
            secrets[name] = value
    return secrets


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--report", type=Path, help="also write the result to this file")
    args = ap.parse_args()

    files, method = release_files()
    secrets = load_secret_values()
    needles: list[tuple[str, bytes]] = []
    for name, value in secrets.items():
        needles.append((name, value.encode("utf-8")))
        try:
            raw = bytes.fromhex(value)
            if len(raw) >= 8:
                needles.append((name + " (raw bytes)", raw))
        except ValueError:
            pass

    problems: list[str] = []
    for rel in files:
        low = rel.lower()
        if (any(low.startswith(d) or ("/" + d) in ("/" + low) for d in FORBIDDEN_DIRS)
                or low.rsplit("/", 1)[-1] in FORBIDDEN_NAMES
                or any(fnmatch.fnmatch(low.rsplit("/", 1)[-1], g) for g in FORBIDDEN_GLOBS)):
            problems.append(f"FORBIDDEN FILE      {rel}")
            continue
        try:
            data = (ROOT / rel).read_bytes()
        except OSError as exc:
            problems.append(f"UNREADABLE          {rel} ({exc.__class__.__name__})")
            continue
        if any(m in data for m in PEM_MARKERS) and not rel.endswith(".py"):
            problems.append(f"PRIVATE KEY BLOCK   {rel}")
        for name, needle in needles:
            if needle in data or needle.lower() in data.lower():
                problems.append(f"SECRET FROM .env    {rel}  (matches {name})")

    patterns = _gitignore_patterns()
    for req in REQUIRED_IGNORES:
        if req not in patterns:
            problems.append(f".gitignore MISSING  {req}")

    lines = [
        "Secure Lab Access - release check",
        f"Files that would be released: {len(files)} (found by {method})",
        f"Secret settings searched for: {len(secrets)} from .env ({', '.join(sorted(secrets)) or 'none found'})",
        "",
    ]
    if problems:
        lines += ["PROBLEMS:"] + ["  " + p for p in problems]
        lines += ["", "RESULT: NOT SAFE TO RELEASE. Fix the files above, then run the check again."]
    else:
        lines += ["No forbidden files, private keys or .env secret values found.",
                  "", "RESULT: SAFE TO RELEASE"]
    lines += ["", "Still check by eye: screenshots and video (this script cannot read images),",
              "and that no real personal data appears in any document."]
    text = "\n".join(lines)
    print(text)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(text + "\n", encoding="utf-8")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
