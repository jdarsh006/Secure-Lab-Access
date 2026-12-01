#!/usr/bin/env python3
"""Load NON-SENSITIVE demo data (requirements doc 1.3: "sample non-sensitive data").

Creates:
  * three demo accounts, one per role: demo_researcher, demo_manager, demo_admin
  * three synthetic resources (made-up instrument data, no real or personal
    data), encrypted into the file store and owned by demo_researcher
  * plain copies of those files in sample_data/, so examiners can see what was loaded

Passwords are random (secrets.token_urlsafe), printed ONCE, and never written
anywhere in plaintext. Only their Argon2id hashes are stored. They are demo
credentials for a lab prototype, not real ones.

Usage (server stopped or running, either is fine):
    python scripts/seed_demo.py
    python scripts/seed_demo.py --env-file path/to/.env

Running it again skips accounts and resources that already exist.
"""
from __future__ import annotations

import argparse
import hashlib
import random
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from audit import AuditEvent, AuditLogger, Outcome  # noqa: E402
from config import DEFAULT_ENV_FILE, ConfigError, load_settings  # noqa: E402
from storage import ResourceExistsError, Role, Storage, UserExistsError  # noqa: E402

SAMPLE_DIR = ROOT / "sample_data"
DEMO_USERS = [
    ("demo_researcher", Role.RESEARCHER),
    ("demo_manager", Role.LAB_MANAGER),
    ("demo_admin", Role.ADMIN),
]


def synthetic_files() -> dict[str, bytes]:
    """Deterministic made-up data (fixed seed), so every install loads identical files."""
    rng = random.Random(20261121)

    plate = ["well,absorbance_450nm,temperature_c"]
    for row in "ABCDEFGH":
        for col in range(1, 13):
            plate.append(f"{row}{col},{rng.uniform(0.05, 2.4):.3f},{rng.uniform(36.6, 37.4):.1f}")

    sensor = ["timestamp_utc,room,co2_ppm,humidity_pct"]
    for hour in range(48):
        day, hh = 1 + hour // 24, hour % 24
        sensor.append(f"2026-11-{day:02d}T{hh:02d}:00:00Z,LAB-2,{rng.randint(420, 900)},{rng.uniform(35, 55):.1f}")

    protocol = "\n".join([
        "SYNTHETIC LAB PROTOCOL v2 (demo data, not a real procedure)",
        "",
        "1. Equilibrate the plate reader to 37.0 C for 15 minutes.",
        "2. Load the 96-well plate; record the plate ID in the run sheet.",
        "3. Read absorbance at 450 nm; export as CSV.",
        "4. Upload the CSV to Secure Lab Access as plate-reader-run-01.csv.",
    ])
    return {
        "plate-reader-run-01.csv": ("\n".join(plate) + "\n").encode(),
        "sensor-log-2026-11.csv": ("\n".join(sensor) + "\n").encode(),
        "lab-protocol-v2.txt": (protocol + "\n").encode(),
    }


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--env-file", type=Path, default=DEFAULT_ENV_FILE)
    args = p.parse_args()
    try:
        settings = load_settings(args.env_file)
    except ConfigError as exc:
        print(exc, file=sys.stderr)
        return 1
    settings.ensure_runtime_dirs()
    storage = Storage.open(settings)
    audit = AuditLogger(settings.audit_log_path, settings.audit_hmac_key)

    created: list[tuple[str, str, str]] = []
    try:
        print("Demo accounts")
        for username, role in DEMO_USERS:
            password = secrets.token_urlsafe(12)          # 16 random characters
            try:
                user = storage.users.enroll_user(username, password, role)
            except UserExistsError:
                print(f"  {username:<16} already exists, skipped")
                continue
            audit.log(AuditEvent.USER_ENROLLED, outcome=Outcome.SUCCESS, target_user_id=user.user_id,
                      target_username=user.username, new_role=user.role, reason="seed_demo")
            created.append((username, role.value, password))
            print(f"  {username:<16} created ({role.value})")

        owner = storage.users.get_user_by_name("demo_researcher")
        SAMPLE_DIR.mkdir(exist_ok=True)
        print("\nDemo resources (synthetic data)")
        for name, data in synthetic_files().items():
            (SAMPLE_DIR / name).write_bytes(data)
            sha = hashlib.sha256(data).hexdigest()
            try:
                with storage.files.begin_upload(name, owner.user_id, len(data)) as up:
                    up.write(data)
                    rec = up.commit(sha)
            except ResourceExistsError:
                print(f"  {name:<26} already in the store, skipped")
                continue
            audit.log(AuditEvent.UPLOAD_COMPLETED, outcome=Outcome.SUCCESS, resource=rec.name,
                      size=rec.size_bytes, sha256=rec.sha256, reason="seed_demo")
            print(f"  {name:<26} {len(data):>6} bytes  sha256 {sha[:16]}...")
    finally:
        audit.close()
        storage.close()

    if created:
        print("\nPasswords (shown ONCE; only Argon2id hashes are stored):")
        for username, role, password in created:
            print(f"  {username:<16} {role:<12} {password}")
        print("\nThese are demo credentials: keep them out of screenshots and the repository.")
    print(f"\nPlain copies of the sample files: {SAMPLE_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
