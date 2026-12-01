"""Privacy-preserving, tamper-evident audit log (JSON Lines).

What a record may contain
-------------------------
Only named top-level fields (event, outcome, user id/name/role, source IP,
op, resource name) plus `details` whose keys are on an allowlist. Values must
be short scalars. Any detail key that is not allowlisted, or that looks like
a secret (password, key, token, payload, ...), is dropped, and the record
notes how many keys were dropped. So passwords, session keys, session IDs and
message or file contents can't reach the log, even through a careless call.

Identifiers that must not appear in plain text are replaced with keyed
pseudonyms (HMAC-SHA256):
  * session_ref  = pseudonym of SHA-256(session_id). Correlates one session's
                   events without exposing the session ID.
  * subject_ref  = pseudonym of the username typed at a failed login (made by
                   storage.UserService). Repeated attempts can be correlated
                   without storing what was typed, which might be a password.

Tamper evidence
---------------
Each line carries `seq`, `prev` (the previous line's mac) and
`mac = HMAC(chain_key, canonical JSON of the line without mac)`. Editing,
deleting or reordering any line breaks the chain at that point. verify()
reports where. (Cutting lines off the END is only detectable by comparing
with an earlier seq count. The server logs its last seq at shutdown for that
reason.)

CLI (reads the key and path from .env):
    python audit.py verify
    python audit.py tail -n 50 [--event ACCESS_DENIED]
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Callable

import crypto_engine as ce


class AuditEvent(str, Enum):
    # Server lifecycle
    SERVER_START = "SERVER_START"
    SERVER_STOP = "SERVER_STOP"
    AUDIT_CHAIN_BROKEN = "AUDIT_CHAIN_BROKEN"
    # Authentication
    AUTH_SUCCESS = "AUTH_SUCCESS"
    AUTH_FAILURE = "AUTH_FAILURE"
    AUTH_LOCKOUT = "AUTH_LOCKOUT"
    # Sessions
    LOGOUT = "LOGOUT"
    SESSION_EXPIRED = "SESSION_EXPIRED"
    SESSION_INVALID = "SESSION_INVALID"
    SESSION_REVOKED = "SESSION_REVOKED"
    SESSION_CLOSED = "SESSION_CLOSED"
    # Authorization
    ACCESS_GRANTED = "ACCESS_GRANTED"
    ACCESS_DENIED = "ACCESS_DENIED"
    # Message security (values match crypto_engine audit_event codes)
    REPLAY_DETECTED = "REPLAY_DETECTED"
    INTEGRITY_FAILURE = "INTEGRITY_FAILURE"
    STALE_TIMESTAMP = "STALE_TIMESTAMP"
    MALFORMED_MESSAGE = "MALFORMED_MESSAGE"
    SESSION_MISMATCH = "SESSION_MISMATCH"
    SEQUENCE_EXHAUSTED = "SEQUENCE_EXHAUSTED"
    FILE_INTEGRITY_FAILURE = "FILE_INTEGRITY_FAILURE"
    PROTOCOL_ERROR = "PROTOCOL_ERROR"
    # Administration and resources
    USER_ENROLLED = "USER_ENROLLED"
    USER_DISABLED = "USER_DISABLED"
    USER_ENABLED = "USER_ENABLED"
    ROLE_CHANGED = "ROLE_CHANGED"
    PASSWORD_RESET = "PASSWORD_RESET"
    UPLOAD_COMPLETED = "UPLOAD_COMPLETED"
    UPLOAD_ABORTED = "UPLOAD_ABORTED"
    RESOURCE_DELETED = "RESOURCE_DELETED"


class Outcome(str, Enum):
    SUCCESS = "success"
    FAILURE = "failure"
    DENIED = "denied"
    INFO = "info"


# Detail keys allowed in records. Everything else is dropped.
ALLOWED_DETAIL_KEYS = frozenset({
    "reason", "action", "permission", "error",
    "target_user_id", "target_username", "old_role", "new_role",
    "size", "chunks", "sha256", "chars", "limit", "count",
    "lockout_seconds", "rejected_seq", "failures", "revoked_sessions",
    "last_seq", "line", "self_enrolled",
})
# Defence in depth: even an allowlisted key is dropped if it contains one of these
_FORBIDDEN_KEY_PARTS = ("password", "passwd", "secret", "token", "payload", "plaintext",
                        "ciphertext", "nonce", "session_id", "session_key", "privkey", "_key")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_MAX_STR = 200
_GENESIS = "0" * 64
_CHAIN_LABEL = b"SecureLabAccess/v1/audit-chain"
_REF_LABEL = b"SecureLabAccess/v1/audit-ref"


def _clean_str(value: object) -> str:
    s = _CTRL.sub("?", str(value))
    return s if len(s) <= _MAX_STR else s[: _MAX_STR - 3] + "..."


def _clean_value(value: object) -> object:
    if isinstance(value, Enum):
        value = value.value
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return round(value, 3)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return "[binary dropped]"   # raw bytes never belong in the log
    return _clean_str(value)


def _clean_details(details: dict[str, Any]) -> tuple[dict[str, Any], int]:
    clean, dropped = {}, 0
    for k, v in details.items():
        if v is None:
            continue
        kl = k.lower()
        if k not in ALLOWED_DETAIL_KEYS or any(p in kl for p in _FORBIDDEN_KEY_PARTS):
            dropped += 1
            continue
        clean[k] = _clean_value(v)
    return clean, dropped


def _canonical(record: dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


@dataclass(frozen=True, slots=True)
class VerifyResult:
    ok: bool
    records: int
    last_seq: int
    last_mac: str
    problem: str | None = None     # first problem found, with its line number


class AuditLogger:
    def __init__(self, path: Path | str, hmac_key: bytes, *, clock: Callable[[], float] = time.time) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(self.path.parent, 0o700)
        self._chain_key = ce.hkdf_derive(hmac_key, info=_CHAIN_LABEL)
        self._ref_key = ce.hkdf_derive(hmac_key, info=_REF_LABEL)
        self._clock = clock
        self._lock = threading.Lock()

        self.startup_check = self.verify()
        self._seq, self._prev = self.startup_check.last_seq, self.startup_check.last_mac
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self._fh = os.fdopen(fd, "a", encoding="ascii", buffering=1)
        if os.name == "posix":
            os.chmod(self.path, 0o600)
        if not self.startup_check.ok:
            self.log(AuditEvent.AUDIT_CHAIN_BROKEN, outcome=Outcome.FAILURE,
                     reason=self.startup_check.problem, last_seq=self._seq)

    # -- pseudonyms ------------------------------------------------------
    def session_ref(self, session_hash: bytes) -> str:
        return ce.keyed_fingerprint(self._ref_key, session_hash, label="audit-session", hex_chars=16)

    # -- writing ---------------------------------------------------------
    def log(
        self,
        event: AuditEvent | str,
        *,
        outcome: Outcome | str,
        user_id: int | None = None,
        username: str | None = None,
        role: object = None,
        subject_ref: str | None = None,
        session_hash: bytes | None = None,
        source_ip: str | None = None,
        op: object = None,
        resource: str | None = None,
        **details: Any,
    ) -> dict[str, Any]:
        """Append one record and return it exactly as written (useful in tests)."""
        event = AuditEvent(event).value
        outcome = Outcome(outcome).value
        body: dict[str, Any] = {"event": event, "outcome": outcome}
        for name, value in (("user_id", user_id), ("username", username), ("role", role),
                            ("subject_ref", subject_ref), ("source_ip", source_ip),
                            ("op", op), ("resource", resource)):
            if value is not None:
                body[name] = _clean_value(value)
        if session_hash is not None:
            body["session_ref"] = self.session_ref(session_hash)
        clean, dropped = _clean_details(details)
        if clean:
            body["details"] = clean
        if dropped:
            body["dropped_fields"] = dropped

        with self._lock:
            self._seq += 1
            ts = dt.datetime.fromtimestamp(self._clock(), dt.timezone.utc)
            record = {"seq": self._seq, "ts": ts.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                      **body, "prev": self._prev}
            mac = hmac.new(self._chain_key, _canonical(record), hashlib.sha256).hexdigest()
            record["mac"] = mac
            self._fh.write(json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n")
            self._fh.flush()
            os.fsync(self._fh.fileno())
            self._prev = mac
        return record

    def close(self) -> None:
        with self._lock:
            if not self._fh.closed:
                self._fh.close()

    @property
    def last_seq(self) -> int:
        return self._seq

    # -- reading ---------------------------------------------------------
    def verify(self) -> VerifyResult:
        """Recompute the whole chain. On a break, carries on from the last
        good line, so new records still link onto the end of the log."""
        if not self.path.exists():
            return VerifyResult(True, 0, 0, _GENESIS)
        prev, seq, count, problem = _GENESIS, 0, 0, None
        with open(self.path, "r", encoding="ascii", errors="replace") as fh:
            for lineno, line in enumerate(fh, 1):
                try:
                    rec = json.loads(line)
                    mac = rec.pop("mac")
                    rec_seq = rec["seq"]
                except (ValueError, KeyError, TypeError):
                    problem = problem or f"line {lineno}: unreadable record"
                    continue
                expected = hmac.new(self._chain_key, _canonical(rec), hashlib.sha256).hexdigest()
                if not hmac.compare_digest(expected, str(mac)):
                    problem = problem or f"line {lineno}: mac mismatch (record altered)"
                elif rec.get("prev") != prev:
                    problem = problem or f"line {lineno}: chain break (record removed, inserted or reordered)"
                elif rec_seq != seq + 1:
                    problem = problem or f"line {lineno}: sequence jump {seq} -> {rec_seq}"
                prev, seq = str(mac), int(rec_seq) if isinstance(rec_seq, int) else seq
                count += 1
        return VerifyResult(problem is None, count, seq, prev, problem)

    def tail(self, limit: int = 100, event: str | None = None) -> list[dict[str, Any]]:
        """Last `limit` records, optionally of one event type. The mac and prev
        fields are left out because readers don't need them."""
        out: deque[dict[str, Any]] = deque(maxlen=max(1, min(limit, 1000)))
        if not self.path.exists():
            return []
        with open(self.path, "r", encoding="ascii", errors="replace") as fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if event and rec.get("event") != event:
                    continue
                rec.pop("mac", None)
                rec.pop("prev", None)
                out.append(rec)
        return list(out)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _main() -> int:
    from config import ConfigError, load_settings

    p = argparse.ArgumentParser(description="Inspect the Secure Lab Access audit log")
    p.add_argument("--env-file", type=Path, default=None)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("verify", help="check the hash chain")
    t = sub.add_parser("tail", help="print recent records")
    t.add_argument("-n", type=int, default=20)
    t.add_argument("--event", default=None)
    args = p.parse_args()

    try:
        settings = load_settings(args.env_file) if args.env_file else load_settings()
    except ConfigError as exc:
        print(exc, file=sys.stderr)
        return 1
    # Read-only use: don't create the log or append to it
    reader = AuditLogger.__new__(AuditLogger)
    reader.path = settings.audit_log_path
    reader._chain_key = ce.hkdf_derive(settings.audit_hmac_key, info=_CHAIN_LABEL)

    if args.cmd == "verify":
        r = reader.verify()
        status = "OK" if r.ok else "BROKEN"
        print(f"{status}: {r.records} records, last seq {r.last_seq}" + (f"\n  {r.problem}" if r.problem else ""))
        return 0 if r.ok else 2
    for rec in reader.tail(args.n, args.event):
        print(json.dumps(rec, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
