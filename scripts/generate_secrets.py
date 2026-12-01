#!/usr/bin/env python3
"""Create a ready-to-use .env from .env.example, with fresh CSPRNG secrets.

Usage (works the same on Windows, macOS and Linux):
    python scripts/generate_secrets.py --output .env
    python scripts/generate_secrets.py --output .env --force    # replace an existing .env

Without --output the result is printed to stdout. Prefer --output: in Windows
PowerShell 5, `> .env` writes UTF-16, which python-dotenv can't read.

Only the long-term secret keys are filled in. Passphrases are left empty
on purpose: you choose them yourself.
"""
from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path

TEMPLATE = Path(__file__).resolve().parent.parent / ".env.example"
GENERATED_KEYS = ("FILE_ENCRYPTION_KEY", "AUDIT_HMAC_KEY")


def build() -> str:
    out_lines = []
    for line in TEMPLATE.read_text(encoding="utf-8").splitlines():
        key = line.split("=", 1)[0].strip()
        if key in GENERATED_KEYS and line.strip().endswith("="):
            line = f"{key}={secrets.token_hex(32)}"  # 256 bits from the OS CSPRNG
        out_lines.append(line)
    return "\n".join(out_lines) + "\n"


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--output", "-o", type=Path, help="file to write (e.g. .env)")
    p.add_argument("--force", action="store_true", help="overwrite an existing output file")
    args = p.parse_args()

    if not TEMPLATE.is_file():
        print(f"error: template not found: {TEMPLATE}", file=sys.stderr)
        return 1
    content = build()

    if args.output is None:
        sys.stdout.write(content)
        if sys.stdout.isatty():
            print("\n# warning: secrets were printed to the terminal; use --output .env instead.",
                  file=sys.stderr)
        return 0

    if args.output.exists() and not args.force:
        print(f"error: {args.output} already exists (use --force to replace it; "
              "this makes existing encrypted files unreadable)", file=sys.stderr)
        return 1
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(args.output, flags, 0o600)           # private from the moment it exists
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    if os.name == "posix":
        os.chmod(args.output, 0o600)
    print(f"Wrote {args.output} with fresh FILE_ENCRYPTION_KEY and AUDIT_HMAC_KEY.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
