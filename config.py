"""Load and validate settings from the environment and .env.

Precedence: real environment variables > .env file > built-in defaults.
Long-term secrets have no defaults: if they are missing, startup fails.

Every problem is collected and reported at once. Error messages name the
setting but never echo its value, so a misconfigured key is never printed.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

from dotenv import dotenv_values

PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_ENV_FILE = PROJECT_ROOT / ".env"

KEY_BYTES = 32
_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}

# Mirrors .env.example. Secrets are deliberately absent.
_DEFAULTS: dict[str, str] = {
    "SERVER_HOST": "127.0.0.1",
    "SERVER_PORT": "8443",
    "TLS_SERVER_NAME": "localhost",
    "TLS_CA_FILE": "certs/ca.crt",
    "TLS_CERT_FILE": "certs/server.crt",
    "TLS_KEY_FILE": "certs/server.key",
    "TLS_KEY_PASSPHRASE": "",
    "SESSION_TTL_SECONDS": "900",
    "MAX_CLOCK_SKEW_SECONDS": "30",
    "MAX_FAILED_ATTEMPTS": "5",
    "MAX_FAILED_ATTEMPTS_PER_IP": "20",
    "FAILED_ATTEMPT_WINDOW_SECONDS": "300",
    "LOCKOUT_SECONDS": "60",
    "ARGON2_TIME_COST": "3",
    "ARGON2_MEMORY_COST_KIB": "65536",
    "ARGON2_PARALLELISM": "4",
    "ALLOW_SELF_ENROLLMENT": "false",
    "MAX_FRAME_BYTES": "1048576",
    "FILE_CHUNK_BYTES": "262144",
    "MAX_UPLOAD_BYTES": "104857600",
    "DB_PATH": "var/lab.db",
    "STORAGE_DIR": "var/storage",
    "AUDIT_LOG_PATH": "var/logs/audit.jsonl",
    "LOG_LEVEL": "INFO",
}


class ConfigError(Exception):
    """Raised when the configuration is missing or invalid."""


class _Reader:
    """Typed accessors that record errors instead of raising one at a time."""

    def __init__(self, mapping: Mapping[str, str | None], base_dir: Path) -> None:
        self._m = mapping
        self._base = base_dir
        self.errors: list[str] = []

    def _raw(self, name: str) -> str:
        value = self._m.get(name)
        if value is None or str(value).strip() == "":
            value = _DEFAULTS.get(name, "")
        return str(value).strip()

    def text(self, name: str, *, required: bool = True) -> str:
        value = self._raw(name)
        if required and not value:
            self.errors.append(f"{name} is required")
        return value

    def integer(self, name: str, lo: int, hi: int) -> int:
        raw = self._raw(name)
        try:
            value = int(raw, 10)
        except ValueError:
            self.errors.append(f"{name} must be an integer")
            return lo
        if not lo <= value <= hi:
            self.errors.append(f"{name} must be between {lo} and {hi}")
        return value

    def boolean(self, name: str) -> bool:
        raw = self._raw(name).lower()
        if raw in {"1", "true", "yes", "on"}:
            return True
        if raw in {"0", "false", "no", "off"}:
            return False
        self.errors.append(f"{name} must be true or false")
        return False

    def path(self, name: str) -> Path:
        raw = self.text(name)
        p = Path(raw).expanduser()
        return p if p.is_absolute() else (self._base / p)

    def secret_key(self, name: str) -> bytes:
        raw = self._raw(name)
        if not raw:
            self.errors.append(f"{name} is required (run: python scripts/generate_secrets.py --output .env)")
            return b""
        try:
            key = bytes.fromhex(raw)
        except ValueError:
            self.errors.append(f"{name} must be hex encoded")
            return b""
        if len(key) != KEY_BYTES:
            self.errors.append(f"{name} must be {KEY_BYTES} bytes ({KEY_BYTES * 2} hex characters)")
        elif len(set(key)) < 8:
            self.errors.append(f"{name} has too little variety to be random; regenerate it")
        return key


@dataclass(frozen=True)
class Settings:
    # Network / TLS
    server_host: str
    server_port: int
    tls_server_name: str
    tls_ca_file: Path
    tls_cert_file: Path
    tls_key_file: Path
    tls_key_passphrase: str | None = field(repr=False)
    # Secrets (hidden from repr so they never land in logs or tracebacks)
    file_encryption_key: bytes = field(repr=False)
    audit_hmac_key: bytes = field(repr=False)
    # Sessions
    session_ttl_seconds: int = 900
    max_clock_skew_seconds: int = 30
    # Throttling
    max_failed_attempts: int = 5
    max_failed_attempts_per_ip: int = 20
    failed_attempt_window_seconds: int = 300
    lockout_seconds: int = 60
    # Argon2id
    argon2_time_cost: int = 3
    argon2_memory_cost_kib: int = 65536
    argon2_parallelism: int = 4
    # Enrollment / limits
    allow_self_enrollment: bool = False
    max_frame_bytes: int = 1_048_576
    file_chunk_bytes: int = 262_144
    max_upload_bytes: int = 104_857_600
    # Paths
    db_path: Path = PROJECT_ROOT / "var/lab.db"
    storage_dir: Path = PROJECT_ROOT / "var/storage"
    audit_log_path: Path = PROJECT_ROOT / "var/logs/audit.jsonl"
    log_level: str = "INFO"

    @classmethod
    def from_mapping(cls, mapping: Mapping[str, str | None], *, base_dir: Path = PROJECT_ROOT) -> "Settings":
        r = _Reader(mapping, base_dir)
        s = cls(
            server_host=r.text("SERVER_HOST"),
            server_port=r.integer("SERVER_PORT", 1, 65535),
            tls_server_name=r.text("TLS_SERVER_NAME"),
            tls_ca_file=r.path("TLS_CA_FILE"),
            tls_cert_file=r.path("TLS_CERT_FILE"),
            tls_key_file=r.path("TLS_KEY_FILE"),
            tls_key_passphrase=r.text("TLS_KEY_PASSPHRASE", required=False) or None,
            file_encryption_key=r.secret_key("FILE_ENCRYPTION_KEY"),
            audit_hmac_key=r.secret_key("AUDIT_HMAC_KEY"),
            session_ttl_seconds=r.integer("SESSION_TTL_SECONDS", 30, 86_400),
            max_clock_skew_seconds=r.integer("MAX_CLOCK_SKEW_SECONDS", 1, 300),
            max_failed_attempts=r.integer("MAX_FAILED_ATTEMPTS", 1, 100),
            max_failed_attempts_per_ip=r.integer("MAX_FAILED_ATTEMPTS_PER_IP", 1, 10_000),
            failed_attempt_window_seconds=r.integer("FAILED_ATTEMPT_WINDOW_SECONDS", 1, 86_400),
            lockout_seconds=r.integer("LOCKOUT_SECONDS", 1, 86_400),
            argon2_time_cost=r.integer("ARGON2_TIME_COST", 1, 20),
            argon2_memory_cost_kib=r.integer("ARGON2_MEMORY_COST_KIB", 19_456, 4_194_304),
            argon2_parallelism=r.integer("ARGON2_PARALLELISM", 1, 64),
            allow_self_enrollment=r.boolean("ALLOW_SELF_ENROLLMENT"),
            max_frame_bytes=r.integer("MAX_FRAME_BYTES", 65_536, 64 * 1024 * 1024),
            file_chunk_bytes=r.integer("FILE_CHUNK_BYTES", 4_096, 16 * 1024 * 1024),
            max_upload_bytes=r.integer("MAX_UPLOAD_BYTES", 0, 10 * 1024 ** 3),
            db_path=r.path("DB_PATH"),
            storage_dir=r.path("STORAGE_DIR"),
            audit_log_path=r.path("AUDIT_LOG_PATH"),
            log_level=r.text("LOG_LEVEL").upper(),
        )

        # Cross-field rules
        errors = r.errors
        if s.file_encryption_key and s.file_encryption_key == s.audit_hmac_key:
            errors.append("FILE_ENCRYPTION_KEY and AUDIT_HMAC_KEY must be different keys")
        if s.max_failed_attempts_per_ip < s.max_failed_attempts:
            errors.append("MAX_FAILED_ATTEMPTS_PER_IP must be >= MAX_FAILED_ATTEMPTS")
        # OWASP Argon2id floor: m >= 19 MiB needs t >= 2; with t = 1 use m >= 46 MiB
        if s.argon2_time_cost == 1 and s.argon2_memory_cost_kib < 47_104:
            errors.append("ARGON2_TIME_COST=1 needs ARGON2_MEMORY_COST_KIB >= 47104")
        # A file chunk plus its envelope header and tag must fit in one frame
        if s.file_chunk_bytes + 4_096 > s.max_frame_bytes:
            errors.append("FILE_CHUNK_BYTES + 4096 must be <= MAX_FRAME_BYTES")
        if s.log_level not in _LOG_LEVELS:
            errors.append(f"LOG_LEVEL must be one of {sorted(_LOG_LEVELS)}")

        if errors:
            raise ConfigError("Invalid configuration:\n  - " + "\n  - ".join(errors))
        return s

    def ensure_runtime_dirs(self) -> None:
        """Create runtime folders that only the server's OS user can open."""
        for d in (self.db_path.parent, self.storage_dir, self.audit_log_path.parent):
            d.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                os.chmod(d, 0o700)


def load_settings(
    env_file: Path | None = DEFAULT_ENV_FILE,
    *,
    environ: Mapping[str, str] | None = None,
) -> Settings:
    """Read .env (if present), let real environment variables override it, validate."""
    merged: dict[str, str | None] = {}
    if env_file is not None and Path(env_file).is_file():
        merged.update(dotenv_values(env_file))
    env = os.environ if environ is None else environ
    merged.update({k: v for k, v in env.items() if k in _DEFAULTS or k in {
        "FILE_ENCRYPTION_KEY", "AUDIT_HMAC_KEY"}})
    return Settings.from_mapping(merged)
