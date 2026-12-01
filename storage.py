"""Persistent state: users (Argon2id), login throttling, sessions, encrypted files.

Things the database never stores:
  * plaintext passwords (only Argon2id PHC strings, each with its own salt)
  * session IDs or session keys. Sessions are looked up by SHA-256(session_id),
    so a leaked database row can't be used as a login. Session keys stay in
    the server's memory only.
  * usernames typed at failed logins. Throttle keys are keyed HMACs, because
    people sometimes type their password into the username field.
  * plaintext file contents. Every blob is chunked AES-256-GCM with its own key.

All time checks use an injectable `clock`, so tests can move time forward
without sleeping.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import threading
import time
import unicodedata
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO, Callable, Iterator, Sequence

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

import crypto_engine as ce

if TYPE_CHECKING:  # pragma: no cover
    from config import Settings

Clock = Callable[[], float]


# ---------------------------------------------------------------------------
# Domain constants
# ---------------------------------------------------------------------------
class Role(str, Enum):
    RESEARCHER = "Researcher"
    LAB_MANAGER = "Lab_Manager"
    ADMIN = "Admin"


USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{2,31}$")
RESOURCE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._() -]{0,127}$")
MIN_PASSWORD_CHARS = 12
MAX_PASSWORD_BYTES = 1024   # caps Argon2 input to prevent huge-input DoS

GENERIC_AUTH_FAILURE = "Authentication failed."   # the only text a client ever sees

SCHEMA_VERSION = 1
_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS schema_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    user_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL CHECK (role IN ('Researcher', 'Lab_Manager', 'Admin')),
    is_active     INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at    REAL    NOT NULL,
    updated_at    REAL    NOT NULL,
    disabled_at   REAL
);
CREATE TABLE IF NOT EXISTS sessions (
    session_hash  BLOB    PRIMARY KEY CHECK (length(session_hash) = 32),
    user_id       INTEGER NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    created_at    REAL    NOT NULL,
    expires_at    REAL    NOT NULL,
    last_seen_at  REAL    NOT NULL,
    revoked_at    REAL,
    revoke_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user_active
    ON sessions(user_id) WHERE revoked_at IS NULL;
CREATE TABLE IF NOT EXISTS auth_throttle (
    throttle_key  TEXT    PRIMARY KEY,
    failures      INTEGER NOT NULL DEFAULT 0,
    window_start  REAL    NOT NULL,
    locked_until  REAL    NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS resources (
    resource_id   TEXT    PRIMARY KEY CHECK (length(resource_id) = 32),
    name          TEXT    NOT NULL UNIQUE,
    owner_id      INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    size_bytes    INTEGER NOT NULL CHECK (size_bytes >= 0),
    sha256        TEXT    NOT NULL CHECK (length(sha256) = 64),
    created_at    REAL    NOT NULL
);
INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('schema_version', '{SCHEMA_VERSION}');
"""


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------
class StorageError(Exception):
    """Base class. Messages are safe to show to an authorised caller."""


class ValidationError(StorageError):
    pass


class UserExistsError(StorageError):
    pass


class UserNotFoundError(StorageError):
    pass


class LastAdminError(StorageError):
    """Refused: the change would leave no active Admin."""


class ResourceExistsError(StorageError):
    pass


class ResourceNotFoundError(StorageError):
    pass


class UploadLimitError(StorageError):
    pass


class UploadVerificationError(StorageError):
    """The upload's size or SHA-256 didn't match what the client declared."""
    audit_event = "FILE_INTEGRITY_FAILURE"


class SessionInvalidReason(str, Enum):
    UNKNOWN = "unknown"
    EXPIRED = "expired"
    REVOKED = "revoked"              # logout or an admin action
    ACCOUNT_DISABLED = "account_disabled"
    CONNECTION_CLOSED = "connection_closed"   # sessions are bound to one TLS connection
    SERVER_RESTART = "server_restart"         # keys lived only in memory


class SessionInvalidError(StorageError):
    def __init__(self, reason: SessionInvalidReason, user_id: int | None = None) -> None:
        super().__init__(f"session invalid: {reason.value}")
        self.reason = reason
        self.user_id = user_id


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
class Database:
    """One SQLite connection guarded by a lock.

    The asyncio server calls into this from worker threads (asyncio.to_thread),
    because Argon2 is deliberately slow and must not block the event loop.
    """

    def __init__(self, path: Path | str) -> None:
        self._memory = str(path) == ":memory:"
        if not self._memory:
            path = Path(path)
            path.parent.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                os.chmod(path.parent, 0o700)
        self._conn = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False, timeout=10)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            c = self._conn
            c.execute("PRAGMA foreign_keys = ON")
            c.execute("PRAGMA secure_delete = ON")      # overwrite deleted rows (old hashes, sessions)
            c.execute("PRAGMA trusted_schema = OFF")
            if not self._memory:
                c.execute("PRAGMA journal_mode = WAL")
                c.execute("PRAGMA synchronous = FULL")
            c.executescript(_SCHEMA)
        if not self._memory and os.name == "posix":
            os.chmod(path, 0o600)

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """BEGIN IMMEDIATE ... COMMIT, rolled back on any exception. Not reentrant."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            else:
                self._conn.execute("COMMIT")

    def query(self, sql: str, params: Sequence = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def close(self) -> None:
        with self._lock:
            self._conn.close()


# ---------------------------------------------------------------------------
# Input normalisation and validation
# ---------------------------------------------------------------------------
def normalize_username(raw: object) -> str:
    if not isinstance(raw, str):
        return ""
    return unicodedata.normalize("NFKC", raw).strip().lower()


def validate_username(username: str) -> None:
    if not USERNAME_RE.fullmatch(username):
        raise ValidationError("username must be 3-32 chars: a-z, 0-9, '_', '.', '-'")


def _password_bytes(raw: object) -> bytes:
    """NFKC-normalise so the same password typed on different systems hashes the same."""
    if not isinstance(raw, str):
        return b""
    return unicodedata.normalize("NFKC", raw).encode("utf-8")


def validate_new_password(password: str, username: str) -> bytes:
    pw = _password_bytes(password)
    if len(unicodedata.normalize("NFKC", password)) < MIN_PASSWORD_CHARS:
        raise ValidationError(f"password must be at least {MIN_PASSWORD_CHARS} characters")
    if len(pw) > MAX_PASSWORD_BYTES:
        raise ValidationError(f"password must be at most {MAX_PASSWORD_BYTES} bytes")
    if username and username in password.lower():
        raise ValidationError("password must not contain the username")
    return pw


def validate_resource_name(name: object) -> str:
    """Names are display labels only. They never become filesystem paths."""
    if not isinstance(name, str) or not RESOURCE_NAME_RE.fullmatch(name) or ".." in name:
        raise ValidationError("resource name must be 1-128 chars: letters, digits, space, . _ - ( )")
    return name


def _role(value: Role | str) -> Role:
    try:
        return Role(value)
    except ValueError:
        raise ValidationError(f"role must be one of {[r.value for r in Role]}") from None


# ---------------------------------------------------------------------------
# Login throttling (per username and per source IP)
# ---------------------------------------------------------------------------
class LoginThrottle:
    """Fixed-window failure counter with a temporary lockout.

    After `max_failures` failures inside `window_s`, the key is locked for
    `lockout_s`. A lockout applies to usernames that don't exist too, so it
    can't be used to find out which accounts exist.
    """

    def __init__(
        self, db: Database, hmac_key: bytes, *, max_failures_user: int, max_failures_ip: int,
        window_s: float, lockout_s: float, clock: Clock,
    ) -> None:
        self._db = db
        self._key = hmac_key
        self._limits = {"u": max_failures_user, "ip": max_failures_ip}
        self._window = window_s
        self._lockout = lockout_s
        self._clock = clock

    def user_key(self, username: str) -> str:
        return "u:" + ce.keyed_fingerprint(self._key, username, label="throttle-user")

    def ip_key(self, ip: str) -> str:
        return "ip:" + ce.keyed_fingerprint(self._key, ip, label="throttle-ip")

    def retry_after(self, *keys: str) -> float:
        """Seconds until every given key is unlocked (0 = not locked)."""
        now = self._clock()
        marks = ",".join("?" * len(keys))
        rows = self._db.query(f"SELECT locked_until FROM auth_throttle WHERE throttle_key IN ({marks})", keys)
        return max([r["locked_until"] - now for r in rows] + [0.0])

    def record_failure(self, *keys: str) -> float:
        """Count one failure against each key. Returns the lockout length if
        this failure triggered a lockout, else 0."""
        now = self._clock()
        triggered = 0.0
        with self._db.transaction() as c:
            for key in keys:
                limit = self._limits[key.split(":", 1)[0]]
                row = c.execute(
                    "SELECT failures, window_start FROM auth_throttle WHERE throttle_key = ?", (key,)
                ).fetchone()
                failures, window_start, locked_until = 0, now, 0.0
                if row is not None and now - row["window_start"] <= self._window:
                    failures, window_start = row["failures"], row["window_start"]
                failures += 1
                if failures >= limit:
                    locked_until = now + self._lockout
                    failures, window_start = 0, now      # start counting again after the lockout
                    triggered = max(triggered, self._lockout)
                c.execute(
                    """INSERT INTO auth_throttle (throttle_key, failures, window_start, locked_until)
                       VALUES (?, ?, ?, ?)
                       ON CONFLICT(throttle_key) DO UPDATE SET
                         failures = excluded.failures,
                         window_start = excluded.window_start,
                         locked_until = MAX(auth_throttle.locked_until, excluded.locked_until)""",
                    (key, failures, window_start, locked_until),
                )
        return triggered

    def reset(self, key: str) -> None:
        with self._db.transaction() as c:
            c.execute("DELETE FROM auth_throttle WHERE throttle_key = ?", (key,))


# ---------------------------------------------------------------------------
# Users and authentication
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class UserRecord:
    user_id: int
    username: str
    role: Role
    is_active: bool
    created_at: float

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "UserRecord":
        return cls(row["user_id"], row["username"], Role(row["role"]), bool(row["is_active"]), row["created_at"])


class AuthOutcome(str, Enum):
    SUCCESS = "success"
    INVALID_CREDENTIALS = "invalid_credentials"
    LOCKED_OUT = "locked_out"
    ACCOUNT_DISABLED = "account_disabled"


@dataclass(frozen=True, slots=True)
class AuthResult:
    outcome: AuthOutcome
    user: UserRecord | None
    subject_ref: str          # keyed pseudonym of the attempted username, safe to log
    lockout_seconds: float    # > 0 if locked out (now or by this attempt)

    @property
    def ok(self) -> bool:
        return self.outcome is AuthOutcome.SUCCESS


class UserService:
    def __init__(
        self, db: Database, hasher: PasswordHasher, throttle: LoginThrottle, audit_key: bytes, *, clock: Clock,
    ) -> None:
        self._db = db
        self._ph = hasher
        self._throttle = throttle
        self._audit_key = audit_key
        self._clock = clock
        # Checked when the username doesn't exist, so a login for an unknown
        # user takes about as long as one for a real user
        self._dummy_hash = hasher.hash(secrets.token_urlsafe(32))

    def subject_ref(self, normalized_username: str) -> str:
        """Pseudonym the audit log uses for login attempts."""
        return ce.keyed_fingerprint(self._audit_key, normalized_username, label="audit-subject", hex_chars=16)

    # -- enrollment and management ----------------------------------------
    def enroll_user(self, username: str, password: str, role: Role | str) -> UserRecord:
        name = normalize_username(username)
        validate_username(name)
        pw = validate_new_password(password, name)
        role = _role(role)
        pw_hash = self._ph.hash(pw)
        now = self._clock()
        try:
            with self._db.transaction() as c:
                cur = c.execute(
                    "INSERT INTO users (username, password_hash, role, is_active, created_at, updated_at) "
                    "VALUES (?, ?, ?, 1, ?, ?)",
                    (name, pw_hash, role.value, now, now),
                )
                user_id = cur.lastrowid
        except sqlite3.IntegrityError:
            raise UserExistsError("username unavailable") from None
        return UserRecord(user_id, name, role, True, now)

    def get_user(self, user_id: int) -> UserRecord:
        rows = self._db.query("SELECT * FROM users WHERE user_id = ?", (user_id,))
        if not rows:
            raise UserNotFoundError("no such user")
        return UserRecord.from_row(rows[0])

    def get_user_by_name(self, username: str) -> UserRecord:
        rows = self._db.query("SELECT * FROM users WHERE username = ?", (normalize_username(username),))
        if not rows:
            raise UserNotFoundError("no such user")
        return UserRecord.from_row(rows[0])

    def list_users(self) -> list[UserRecord]:
        return [UserRecord.from_row(r) for r in self._db.query("SELECT * FROM users ORDER BY user_id")]

    def has_admin(self) -> bool:
        return bool(self._db.query("SELECT 1 FROM users WHERE role = 'Admin' AND is_active = 1 LIMIT 1"))

    @staticmethod
    def _guard_last_admin(c: sqlite3.Connection, user_id: int) -> None:
        row = c.execute("SELECT role, is_active FROM users WHERE user_id = ?", (user_id,)).fetchone()
        if row is None:
            raise UserNotFoundError("no such user")
        if row["role"] == Role.ADMIN.value and row["is_active"]:
            (n,) = c.execute("SELECT COUNT(*) FROM users WHERE role = 'Admin' AND is_active = 1").fetchone()
            if n <= 1:
                raise LastAdminError("cannot remove the last active Admin")

    def set_active(self, user_id: int, active: bool) -> list[bytes]:
        """Enable or disable an account. Disabling revokes all of the user's
        sessions in the same transaction. Returns the revoked session hashes
        so the server can also drop their in-memory channels."""
        now = self._clock()
        with self._db.transaction() as c:
            if not active:
                self._guard_last_admin(c, user_id)
            cur = c.execute(
                "UPDATE users SET is_active = ?, updated_at = ?, disabled_at = ? WHERE user_id = ?",
                (int(active), now, None if active else now, user_id),
            )
            if cur.rowcount == 0:
                raise UserNotFoundError("no such user")
            if active:
                return []
            return SessionManager._revoke_user_sessions(c, user_id, SessionInvalidReason.ACCOUNT_DISABLED, now)

    def set_role(self, user_id: int, role: Role | str) -> UserRecord:
        """Change a role. It takes effect on the user's next request, because
        SessionManager.validate() reads the role fresh every time."""
        role = _role(role)
        with self._db.transaction() as c:
            if role is not Role.ADMIN:
                self._guard_last_admin(c, user_id)
            cur = c.execute(
                "UPDATE users SET role = ?, updated_at = ? WHERE user_id = ?", (role.value, self._clock(), user_id)
            )
            if cur.rowcount == 0:
                raise UserNotFoundError("no such user")
        return self.get_user(user_id)

    def reset_password(self, user_id: int, new_password: str) -> list[bytes]:
        """Set a new password and revoke every existing session of the user."""
        user = self.get_user(user_id)
        pw_hash = self._ph.hash(validate_new_password(new_password, user.username))
        now = self._clock()
        with self._db.transaction() as c:
            c.execute("UPDATE users SET password_hash = ?, updated_at = ? WHERE user_id = ?", (pw_hash, now, user_id))
            return SessionManager._revoke_user_sessions(c, user_id, SessionInvalidReason.REVOKED, now)

    # -- authentication -----------------------------------------------------
    def authenticate(self, username: object, password: object, source_ip: str) -> AuthResult:
        """Check credentials, applying throttling.

        The outcome is for the audit log only. Whatever the outcome, the server
        must reply with GENERIC_AUTH_FAILURE unless it is SUCCESS.
        """
        name = normalize_username(username)
        ref = self.subject_ref(name)
        user_key, ip_key = self._throttle.user_key(name), self._throttle.ip_key(source_ip)

        wait = self._throttle.retry_after(user_key, ip_key)
        if wait > 0:
            return AuthResult(AuthOutcome.LOCKED_OUT, None, ref, wait)

        row = None
        if USERNAME_RE.fullmatch(name):
            rows = self._db.query("SELECT * FROM users WHERE username = ?", (name,))
            row = rows[0] if rows else None

        pw = _password_bytes(password)
        stored = row["password_hash"] if row is not None else self._dummy_hash
        verified = False
        if len(pw) <= MAX_PASSWORD_BYTES:
            verified = self._verify(stored, pw)
        else:
            self._verify(self._dummy_hash, b"x")   # keep timing similar

        if row is None or not verified:
            lock = self._throttle.record_failure(user_key, ip_key)
            outcome = AuthOutcome.LOCKED_OUT if lock else AuthOutcome.INVALID_CREDENTIALS
            return AuthResult(outcome, None, ref, lock)

        user = UserRecord.from_row(row)
        if not user.is_active:
            return AuthResult(AuthOutcome.ACCOUNT_DISABLED, user, ref, 0.0)

        # Clear the per-username counter. The per-IP counter is left alone, so
        # an attacker can't reset it by logging in to their own account.
        self._throttle.reset(user_key)
        if self._ph.check_needs_rehash(stored):
            with self._db.transaction() as c:
                c.execute("UPDATE users SET password_hash = ?, updated_at = ? WHERE user_id = ?",
                          (self._ph.hash(pw), self._clock(), user.user_id))
        return AuthResult(AuthOutcome.SUCCESS, user, ref, 0.0)

    def _verify(self, stored: str, pw: bytes) -> bool:
        try:
            return self._ph.verify(stored, pw)
        except VerifyMismatchError:
            return False
        except (VerificationError, InvalidHashError):
            return False   # a corrupt stored hash fails closed


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class SessionInfo:
    session_hash: bytes
    user_id: int
    username: str
    role: Role
    created_at: float
    expires_at: float


@dataclass(frozen=True, slots=True)
class NewSession:
    session_id: bytes     # sent to the client once, inside TLS
    session_key: bytes    # sent to the client once, inside TLS; kept only in server memory
    info: SessionInfo


class SessionManager:
    def __init__(self, db: Database, *, ttl_seconds: float, clock: Clock) -> None:
        self._db = db
        self._ttl = ttl_seconds
        self._clock = clock

    @staticmethod
    def session_hash(session_id: bytes) -> bytes:
        return hashlib.sha256(session_id).digest()

    def create(self, user: UserRecord) -> NewSession:
        if not user.is_active:
            raise SessionInvalidError(SessionInvalidReason.ACCOUNT_DISABLED, user.user_id)
        session_id, session_key = ce.generate_session_credentials()
        sh = self.session_hash(session_id)
        now = self._clock()
        with self._db.transaction() as c:
            c.execute(
                "INSERT INTO sessions (session_hash, user_id, created_at, expires_at, last_seen_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (sh, user.user_id, now, now + self._ttl, now),
            )
        info = SessionInfo(sh, user.user_id, user.username, user.role, now, now + self._ttl)
        return NewSession(session_id, session_key, info)

    def validate(self, session_id: bytes) -> SessionInfo:
        """Run on EVERY request. Checks the session exists, isn't revoked or
        expired, and that the user is still active. Returns the user's
        *current* role."""
        sh = self.session_hash(session_id)
        now = self._clock()
        error: SessionInvalidError | None = None
        # Decide inside the transaction, raise after it commits, so that an
        # expiry or disablement revocation is saved, not rolled back.
        with self._db.transaction() as c:
            row = c.execute(
                """SELECT s.*, u.username, u.role, u.is_active
                   FROM sessions s JOIN users u ON u.user_id = s.user_id
                   WHERE s.session_hash = ?""",
                (sh,),
            ).fetchone()
            if row is None:
                error = SessionInvalidError(SessionInvalidReason.UNKNOWN)
            elif row["revoked_at"] is not None:
                try:
                    reason = SessionInvalidReason(row["revoke_reason"])
                except ValueError:
                    reason = SessionInvalidReason.REVOKED
                error = SessionInvalidError(reason, row["user_id"])
            elif not row["is_active"]:
                self._revoke(c, sh, SessionInvalidReason.ACCOUNT_DISABLED, now)
                error = SessionInvalidError(SessionInvalidReason.ACCOUNT_DISABLED, row["user_id"])
            elif now >= row["expires_at"]:
                self._revoke(c, sh, SessionInvalidReason.EXPIRED, now)
                error = SessionInvalidError(SessionInvalidReason.EXPIRED, row["user_id"])
            else:
                c.execute("UPDATE sessions SET last_seen_at = ? WHERE session_hash = ?", (now, sh))
        if error is not None:
            raise error
        return SessionInfo(sh, row["user_id"], row["username"], Role(row["role"]),
                           row["created_at"], row["expires_at"])

    @staticmethod
    def _revoke(c: sqlite3.Connection, sh: bytes, reason: SessionInvalidReason, now: float) -> None:
        c.execute(
            "UPDATE sessions SET revoked_at = ?, revoke_reason = ? WHERE session_hash = ? AND revoked_at IS NULL",
            (now, reason.value, sh),
        )

    def revoke(self, session_id: bytes, reason: SessionInvalidReason = SessionInvalidReason.REVOKED) -> bool:
        with self._db.transaction() as c:
            cur = c.execute(
                "UPDATE sessions SET revoked_at = ?, revoke_reason = ? "
                "WHERE session_hash = ? AND revoked_at IS NULL",
                (self._clock(), reason.value, self.session_hash(session_id)),
            )
            return cur.rowcount == 1

    @staticmethod
    def _revoke_user_sessions(
        c: sqlite3.Connection, user_id: int, reason: SessionInvalidReason, now: float
    ) -> list[bytes]:
        hashes = [r["session_hash"] for r in c.execute(
            "SELECT session_hash FROM sessions WHERE user_id = ? AND revoked_at IS NULL", (user_id,))]
        c.execute(
            "UPDATE sessions SET revoked_at = ?, revoke_reason = ? WHERE user_id = ? AND revoked_at IS NULL",
            (now, reason.value, user_id),
        )
        return hashes

    def revoke_all(self, reason: SessionInvalidReason = SessionInvalidReason.REVOKED) -> int:
        """Called at server start: keys were only in memory, so old sessions can't work anyway."""
        with self._db.transaction() as c:
            return c.execute(
                "UPDATE sessions SET revoked_at = ?, revoke_reason = ? WHERE revoked_at IS NULL",
                (self._clock(), reason.value),
            ).rowcount

    def purge(self, older_than_seconds: float = 7 * 86_400) -> int:
        cutoff = self._clock() - older_than_seconds
        with self._db.transaction() as c:
            return c.execute(
                "DELETE FROM sessions WHERE (revoked_at IS NOT NULL AND revoked_at < ?) OR expires_at < ?",
                (cutoff, cutoff),
            ).rowcount


# ---------------------------------------------------------------------------
# Encrypted file store
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class ResourceRecord:
    resource_id: str
    name: str
    owner_id: int | None
    size_bytes: int
    sha256: str
    created_at: float

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "ResourceRecord":
        return cls(row["resource_id"], row["name"], row["owner_id"], row["size_bytes"], row["sha256"], row["created_at"])


class UploadSession:
    """Encrypts an upload straight to a temp file. Only commit() makes it visible.

    The server feeds this only chunks whose envelope tag has already been
    verified, so unauthenticated bytes are never written to disk.
    """

    def __init__(self, store: "FileStore", name: str, owner_id: int, declared_size: int) -> None:
        self._store = store
        self.name = name
        self.owner_id = owner_id
        self.declared_size = declared_size
        self.resource_id = secrets.token_hex(16)
        self._tmp = store.dir / f".upload-{self.resource_id}.tmp"
        fd = os.open(self._tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        self._fh: BinaryIO = os.fdopen(fd, "wb")
        self._enc = ce.FileEncryptor(store._master, bytes.fromhex(self.resource_id), self._fh,
                                     chunk_size=store.chunk_bytes)
        self._sha = hashlib.sha256()
        self.received = 0
        self._closed = False

    def write(self, chunk: bytes) -> None:
        if self._closed:
            raise StorageError("upload already closed")
        if self.received + len(chunk) > self.declared_size:
            self.abort()
            raise UploadLimitError("upload exceeds declared size")
        self._sha.update(chunk)
        self._enc.update(chunk)
        self.received += len(chunk)

    def commit(self, expected_sha256_hex: str) -> ResourceRecord:
        if self._closed:
            raise StorageError("upload already closed")
        actual = self._sha.hexdigest()
        if self.received != self.declared_size or not hmac.compare_digest(
            actual, str(expected_sha256_hex).lower()
        ):
            self.abort()
            raise UploadVerificationError("upload size or SHA-256 does not match")
        self._enc.finalize()
        self._fh.flush()
        os.fsync(self._fh.fileno())
        self._fh.close()
        self._closed = True

        final = self._store._blob_path(self.resource_id)
        os.replace(self._tmp, final)
        self._store._fsync_dir()
        now = self._store._clock()
        try:
            with self._store._db.transaction() as c:
                c.execute(
                    "INSERT INTO resources (resource_id, name, owner_id, size_bytes, sha256, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (self.resource_id, self.name, self.owner_id, self.received, actual, now),
                )
        except sqlite3.IntegrityError:
            final.unlink(missing_ok=True)   # someone else committed the same name first
            raise ResourceExistsError("a resource with that name already exists") from None
        return ResourceRecord(self.resource_id, self.name, self.owner_id, self.received, actual, now)

    def abort(self) -> None:
        if not self._closed:
            self._closed = True
            try:
                self._fh.close()
            finally:
                self._tmp.unlink(missing_ok=True)

    def __enter__(self) -> "UploadSession":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if exc_type is not None:
            self.abort()


class FileStore:
    def __init__(
        self, db: Database, storage_dir: Path, master_key: bytes, *,
        chunk_bytes: int, max_upload_bytes: int, clock: Clock,
    ) -> None:
        self._db = db
        self.dir = Path(storage_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(self.dir, 0o700)
        # Separate subkey so the master key itself never encrypts data directly
        self._master = ce.hkdf_derive(master_key, info=b"SecureLabAccess/v1/file-master")
        self.chunk_bytes = chunk_bytes
        self.max_upload_bytes = max_upload_bytes
        self._clock = clock

    def _blob_path(self, resource_id: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{32}", resource_id):
            raise ValidationError("bad resource id")
        return self.dir / f"{resource_id}.enc"

    def _fsync_dir(self) -> None:
        if os.name == "posix":
            fd = os.open(self.dir, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

    def cleanup_stale_uploads(self) -> int:
        """Delete half-finished uploads left by a crash. Call at server start."""
        n = 0
        for p in self.dir.glob(".upload-*.tmp"):
            p.unlink(missing_ok=True)
            n += 1
        return n

    def list_resources(self) -> list[ResourceRecord]:
        return [ResourceRecord.from_row(r) for r in self._db.query("SELECT * FROM resources ORDER BY name")]

    def get(self, name: str) -> ResourceRecord:
        rows = self._db.query("SELECT * FROM resources WHERE name = ?", (validate_resource_name(name),))
        if not rows:
            raise ResourceNotFoundError("no such resource")
        return ResourceRecord.from_row(rows[0])

    def begin_upload(self, name: str, owner_id: int, declared_size: int) -> UploadSession:
        name = validate_resource_name(name)
        if not isinstance(declared_size, int) or declared_size < 0:
            raise ValidationError("declared size must be a non-negative integer")
        if declared_size > self.max_upload_bytes:
            raise UploadLimitError(f"file exceeds the {self.max_upload_bytes}-byte upload limit")
        if self._db.query("SELECT 1 FROM resources WHERE name = ?", (name,)):
            raise ResourceExistsError("a resource with that name already exists")
        return UploadSession(self, name, owner_id, declared_size)

    def read(self, name: str) -> tuple[ResourceRecord, Iterator[bytes]]:
        """Return metadata and a generator of verified plaintext chunks. The
        generator also checks the total size and SHA-256 at the end."""
        rec = self.get(name)
        path = self._blob_path(rec.resource_id)

        def chunks() -> Iterator[bytes]:
            sha, total = hashlib.sha256(), 0
            with open(path, "rb") as fh:
                for chunk in ce.decrypt_file_stream(self._master, bytes.fromhex(rec.resource_id), fh):
                    sha.update(chunk)
                    total += len(chunk)
                    yield chunk
            if total != rec.size_bytes or not hmac.compare_digest(sha.hexdigest(), rec.sha256):
                raise ce.FileIntegrityError("stored file does not match its recorded size or SHA-256")

        if not path.is_file():
            raise ce.FileIntegrityError("encrypted blob missing")
        return rec, chunks()

    def delete(self, name: str) -> ResourceRecord:
        rec = self.get(name)
        with self._db.transaction() as c:
            c.execute("DELETE FROM resources WHERE resource_id = ?", (rec.resource_id,))
        self._blob_path(rec.resource_id).unlink(missing_ok=True)
        return rec


# ---------------------------------------------------------------------------
# Facade
# ---------------------------------------------------------------------------
@dataclass
class Storage:
    db: Database
    users: UserService
    sessions: SessionManager
    files: FileStore
    throttle: LoginThrottle

    @classmethod
    def open(cls, settings: "Settings", *, clock: Clock = time.time, db_path: Path | str | None = None) -> "Storage":
        db = Database(db_path if db_path is not None else settings.db_path)
        hasher = PasswordHasher(
            time_cost=settings.argon2_time_cost,
            memory_cost=settings.argon2_memory_cost_kib,
            parallelism=settings.argon2_parallelism,
            hash_len=32,
            salt_len=16,     # new random salt for every hash, made by argon2-cffi
            type=Type.ID,
        )
        throttle_key = ce.hkdf_derive(settings.audit_hmac_key, info=b"SecureLabAccess/v1/throttle")
        throttle = LoginThrottle(
            db, throttle_key,
            max_failures_user=settings.max_failed_attempts,
            max_failures_ip=settings.max_failed_attempts_per_ip,
            window_s=settings.failed_attempt_window_seconds,
            lockout_s=settings.lockout_seconds,
            clock=clock,
        )
        audit_subject_key = ce.hkdf_derive(settings.audit_hmac_key, info=b"SecureLabAccess/v1/audit-subject")
        users = UserService(db, hasher, throttle, audit_subject_key, clock=clock)
        sessions = SessionManager(db, ttl_seconds=settings.session_ttl_seconds, clock=clock)
        files = FileStore(
            db, settings.storage_dir, settings.file_encryption_key,
            chunk_bytes=settings.file_chunk_bytes, max_upload_bytes=settings.max_upload_bytes, clock=clock,
        )
        return cls(db, users, sessions, files, throttle)

    def close(self) -> None:
        self.db.close()
