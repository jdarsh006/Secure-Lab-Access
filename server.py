"""Secure Lab Access server: asyncio + TLS 1.3 + AES-256-GCM envelopes.

Run:
    python server.py                 # serve on SERVER_HOST:SERVER_PORT from .env
    python server.py --init-admin    # create the first Admin (asks for the password; never stored in .env)

Request pipeline for every secure frame (order matters):
    1. Frame length checked against MAX_FRAME_BYTES before reading the body
    2. SecureChannel.open(): direction/session -> GCM tag -> replay -> timestamp
       (nothing in the payload is looked at until the tag has verified)
    3. SessionManager.validate(): exists, not revoked, not expired, user still active
       (re-read from the database on EVERY request, which gives the current role)
    4. rbac.authorize(role, op): default deny
    5. Only now is the payload parsed (JSON) and the handler run
    6. Every grant, denial and security failure goes to the audit log

Sessions are bound to the TLS connection that created them. Closing the
connection revokes the session. Starting the server revokes every session
left over from the last run.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import getpass
import hashlib
import logging
import os
import re
import signal
import ssl
import sys
import time
from pathlib import Path
from typing import Any, Awaitable, Callable

import crypto_engine as ce
import rbac
from audit import AuditEvent, AuditLogger, Outcome
from config import DEFAULT_ENV_FILE, ConfigError, Settings, load_settings
from protocol import (
    CLIENT_SECURE_OPS, FRAME_PLAIN, FRAME_SECURE, RAW_PAYLOAD_OPS, Op, ProtocolError,
    decode_json, encode_json, read_frame, write_frame,
)
from storage import (
    GENERIC_AUTH_FAILURE, AuthOutcome, LastAdminError, ResourceExistsError, ResourceNotFoundError,
    Role, SessionInfo, SessionInvalidError, SessionInvalidReason, Storage, UploadLimitError,
    UploadSession, UploadVerificationError, UserExistsError, UserNotFoundError, ValidationError,
)

log = logging.getLogger("lab.server")

PRE_AUTH_TIMEOUT_S = 30          # time allowed to log in after connecting
IDLE_TIMEOUT_S = 300             # time allowed between requests
MAX_LOGIN_ATTEMPTS_PER_CONN = 5  # on top of the database throttle
MAX_SECURITY_FAILURES = 3        # tag, replay or stale failures before the session is revoked
MAX_CONNECTIONS = 100
MAX_MESSAGE_CHARS = 4096
MAX_AUDIT_VIEW = 500
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# Ops that don't each get an ACCESS_GRANTED line: too frequent, or logged by a more specific event
_NO_GRANT_LOG = frozenset({Op.PING, Op.WHOAMI, Op.LOGOUT, Op.UPLOAD_CHUNK})


class RequestError(Exception):
    """A handler-level failure that becomes an encrypted ERROR reply."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------
class LabServer:
    def __init__(self, settings: Settings, storage: Storage, audit: AuditLogger) -> None:
        self.settings = settings
        self.storage = storage
        self.audit = audit
        self.connections: set[Connection] = set()
        self._handler_tasks: set[asyncio.Task] = set()

    @property
    def active_connections(self) -> int:
        return len(self.connections)

    def build_ssl_context(self) -> ssl.SSLContext:
        s = self.settings
        for f in (s.tls_cert_file, s.tls_key_file):
            if not Path(f).is_file():
                raise ConfigError(f"TLS file not found: {f} (run scripts/generate_certs.py)")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3     # TLS 1.3 only, no fallback
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(s.tls_cert_file, s.tls_key_file, password=s.tls_key_passphrase)
        ctx.options |= ssl.OP_NO_TICKET
        ctx.num_tickets = 0                              # no session resumption: every connection does a full handshake
        return ctx

    async def start(self, host: str | None = None, port: int | None = None) -> asyncio.Server:
        return await asyncio.start_server(
            self._on_client,
            host if host is not None else self.settings.server_host,
            port if port is not None else self.settings.server_port,
            ssl=self.build_ssl_context(),
            ssl_handshake_timeout=10,
        )

    async def _on_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self.active_connections >= MAX_CONNECTIONS:
            writer.close()
            return
        conn = Connection(self, reader, writer)
        task = asyncio.current_task()
        self.connections.add(conn)
        if task is not None:
            self._handler_tasks.add(task)
        try:
            await conn.run()
        finally:
            self.connections.discard(conn)
            self._handler_tasks.discard(task)

    async def shutdown(self, server: asyncio.Server, timeout: float = 10.0) -> None:
        """Stop accepting connections, close the live ones, and wait until every
        handler has finished its cleanup (session revocation and audit records),
        so nothing writes to the audit log after the caller closes it."""
        server.close()
        for conn in list(self.connections):
            conn.closing = True
            conn.writer.close()
        pending = set(self._handler_tasks)
        if pending:
            _, still = await asyncio.wait(pending, timeout=timeout)
            for t in still:
                t.cancel()
            if still:
                log.warning("%d connection handler(s) did not finish within %.0fs", len(still), timeout)
                await asyncio.wait(still, timeout=2)
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(server.wait_closed(), 2)


# ---------------------------------------------------------------------------
# One client connection
# ---------------------------------------------------------------------------
class Connection:
    def __init__(self, server: LabServer, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.srv = server
        self.s = server.settings
        self.st = server.storage
        self.audit = server.audit
        self.reader = reader
        self.writer = writer
        peer = writer.get_extra_info("peername")
        self.ip: str = peer[0] if peer else "unknown"

        self.channel: ce.SecureChannel | None = None
        self.session_id: bytes | None = None
        self.session_hash: bytes | None = None
        self.info: SessionInfo | None = None
        self.upload: UploadSession | None = None
        self.upload_chunks = 0
        self.login_attempts = 0
        self.security_failures = 0
        self.session_ended = False
        self.closing = False

        self.handlers: dict[Op, Callable[[int, Any], Awaitable[None]]] = {
            Op.PING: self._h_ping,
            Op.WHOAMI: self._h_whoami,
            Op.LOGOUT: self._h_logout,
            Op.SEND_MESSAGE: self._h_send_message,
            Op.LIST_RESOURCES: self._h_list_resources,
            Op.READ_RESOURCE: self._h_read_resource,
            Op.UPLOAD_BEGIN: self._h_upload_begin,
            Op.UPLOAD_CHUNK: self._h_upload_chunk,
            Op.UPLOAD_COMMIT: self._h_upload_commit,
            Op.UPLOAD_ABORT: self._h_upload_abort,
            Op.DELETE_RESOURCE: self._h_delete_resource,
            Op.VIEW_AUDIT_LOGS: self._h_view_audit_logs,
            Op.MANAGE_USERS: self._h_manage_users,
        }

    # -- audit helper ----------------------------------------------------
    def _audit(self, event: AuditEvent, outcome: Outcome, **kw: Any) -> None:
        if self.info is not None:
            kw.setdefault("user_id", self.info.user_id)
            kw.setdefault("username", self.info.username)
            kw.setdefault("role", self.info.role)
        if self.session_hash is not None:
            kw.setdefault("session_hash", self.session_hash)
        kw.setdefault("source_ip", self.ip)
        self.audit.log(event, outcome=outcome, **kw)

    # -- main loop ---------------------------------------------------------
    async def run(self) -> None:
        try:
            while not self.closing:
                timeout = IDLE_TIMEOUT_S if self.channel else PRE_AUTH_TIMEOUT_S
                try:
                    ftype, body = await asyncio.wait_for(read_frame(self.reader, self.s.max_frame_bytes), timeout)
                except (asyncio.TimeoutError, asyncio.IncompleteReadError):
                    break
                except ProtocolError as exc:
                    # Framing is lost; there is no safe way to resynchronise
                    self._audit(AuditEvent.PROTOCOL_ERROR, Outcome.FAILURE, reason=type(exc).__name__)
                    break
                if ftype == FRAME_PLAIN:
                    await self._handle_plain(body)
                else:
                    await self._handle_secure(body)
        except (ConnectionError, ssl.SSLError):
            pass
        except Exception:
            log.exception("unexpected error in connection handler")
        finally:
            await self._cleanup()

    async def _cleanup(self) -> None:
        if self.upload is not None:
            name = self.upload.name
            self.upload.abort()
            self.upload = None
            self._audit(AuditEvent.UPLOAD_ABORTED, Outcome.INFO, resource=name, reason="connection_closed")
        if self.session_id is not None and not self.session_ended:
            revoked = await asyncio.to_thread(
                self.st.sessions.revoke, self.session_id, SessionInvalidReason.CONNECTION_CLOSED)
            if revoked:
                self._audit(AuditEvent.SESSION_CLOSED, Outcome.INFO, reason="connection_closed")
        self._end_session()
        try:
            self.writer.close()
            await asyncio.wait_for(self.writer.wait_closed(), 5)
        except Exception:
            pass

    def _end_session(self) -> None:
        """Forget the in-memory keys. The database row was already revoked."""
        self.channel = None
        self.session_ended = True

    # -- sending -----------------------------------------------------------
    async def _send_plain(self, obj: dict[str, Any]) -> None:
        await write_frame(self.writer, FRAME_PLAIN, encode_json(obj))

    async def _send_secure(self, op: Op, payload: bytes) -> None:
        assert self.channel is not None
        await write_frame(self.writer, FRAME_SECURE, self.channel.seal(op.value, payload))

    async def _reply(self, seq: int, data: dict[str, Any]) -> None:
        await self._send_secure(Op.RESPONSE, encode_json({"ok": True, "re": seq, "data": data}))

    async def _send_error(self, seq: int | None, code: str, message: str, **extra: Any) -> None:
        body = {"ok": False, "re": seq, "error": code, "message": message, **extra}
        if self.channel is not None:
            await self._send_secure(Op.ERROR, encode_json(body))
        else:
            await self._send_plain(body)

    # -- before login (plain frames, TLS only) -------------------------------
    async def _handle_plain(self, body: bytes) -> None:
        if self.channel is not None or self.session_ended:
            # Once a session exists, every message must be an encrypted envelope (no downgrade)
            self._audit(AuditEvent.PROTOCOL_ERROR, Outcome.DENIED, reason="plaintext_after_login")
            self.closing = True
            return
        try:
            req = decode_json(body)
        except ValueError:
            await self._send_plain({"ok": False, "error": "bad_request", "message": "Malformed request."})
            self.closing = True
            return
        op = req.get("op")
        if op == Op.LOGIN.value:
            await self._login(req)
        elif op == Op.ENROLL.value:
            await self._self_enroll(req)
        else:
            await self._send_plain({"ok": False, "error": "login_required", "message": "Log in first."})

    async def _login(self, req: dict[str, Any]) -> None:
        self.login_attempts += 1
        if self.login_attempts > MAX_LOGIN_ATTEMPTS_PER_CONN:
            await self._send_plain({"ok": False, "error": "auth_failed", "message": GENERIC_AUTH_FAILURE})
            self.closing = True
            return
        username, password = req.get("username"), req.get("password")
        req.clear()
        result = await asyncio.to_thread(self.st.users.authenticate, username, password, self.ip)
        del password

        if not result.ok:
            event = AuditEvent.AUTH_LOCKOUT if result.outcome is AuthOutcome.LOCKED_OUT else AuditEvent.AUTH_FAILURE
            self._audit(
                event, Outcome.FAILURE, subject_ref=result.subject_ref,
                user_id=result.user.user_id if result.user else None,
                reason=result.outcome.value,
                lockout_seconds=round(result.lockout_seconds) if result.lockout_seconds else None,
            )
            # Same reply for a wrong password, unknown user, lockout or disabled account
            await self._send_plain({"ok": False, "error": "auth_failed", "message": GENERIC_AUTH_FAILURE})
            return

        try:
            ns = await asyncio.to_thread(self.st.sessions.create, result.user)
        except SessionInvalidError:
            await self._send_plain({"ok": False, "error": "auth_failed", "message": GENERIC_AUTH_FAILURE})
            return
        self.channel = ce.SecureChannel(
            ns.session_id, ns.session_key, is_server=True, max_clock_skew_ms=self.s.max_clock_skew_seconds * 1000)
        self.session_id, self.session_hash, self.info = ns.session_id, ns.info.session_hash, ns.info
        self._audit(AuditEvent.AUTH_SUCCESS, Outcome.SUCCESS)
        # The key travels once, inside TLS 1.3. After this it exists only in the two SecureChannels.
        await self._send_plain({
            "ok": True,
            "session_id": _b64(ns.session_id),
            "session_key": _b64(ns.session_key),
            "expires_at": int(ns.info.expires_at),
            "username": ns.info.username,
            "role": ns.info.role.value,
            "permissions": sorted(p.value for p in rbac.permissions_for(ns.info.role)),
            "server_time_ms": _now_ms(),
            "chunk_bytes": self.s.file_chunk_bytes,
            "max_frame_bytes": self.s.max_frame_bytes,
        })

    async def _self_enroll(self, req: dict[str, Any]) -> None:
        self.login_attempts += 1   # enrollment counts against the per-connection attempt limit
        if not self.s.allow_self_enrollment:
            await self._send_plain({"ok": False, "error": "enrollment_disabled",
                                    "message": "Self-enrollment is disabled. Ask an Admin."})
            return
        if self.login_attempts > MAX_LOGIN_ATTEMPTS_PER_CONN:
            self.closing = True
            return
        username, password = req.get("username"), req.get("password")
        req.clear()
        try:
            user = await asyncio.to_thread(self.st.users.enroll_user, str(username), str(password), Role.RESEARCHER)
        except ValidationError as exc:
            await self._send_plain({"ok": False, "error": "bad_request", "message": str(exc)})
            return
        except UserExistsError:
            await self._send_plain({"ok": False, "error": "conflict", "message": "Username unavailable."})
            return
        self._audit(AuditEvent.USER_ENROLLED, Outcome.SUCCESS, user_id=user.user_id, username=user.username,
                    role=user.role, self_enrolled=True)
        await self._send_plain({"ok": True, "username": user.username, "role": user.role.value})

    # -- after login (secure envelopes) -------------------------------------
    async def _handle_secure(self, body: bytes) -> None:
        if self.channel is None:
            self._audit(AuditEvent.SESSION_INVALID, Outcome.DENIED, reason="no_session_on_connection")
            await self._send_plain({"ok": False, "error": "login_required", "message": "Log in first."})
            self.closing = True
            return

        # (2) Authenticate the envelope. No plaintext unless every check passes.
        try:
            msg = self.channel.open(body)
        except ce.CryptoError as exc:
            await self._security_failure(exc)
            return

        # (3) Re-check the session against the database
        try:
            self.info = await asyncio.to_thread(self.st.sessions.validate, self.session_id)
        except SessionInvalidError as exc:
            expired = exc.reason is SessionInvalidReason.EXPIRED
            self._audit(AuditEvent.SESSION_EXPIRED if expired else AuditEvent.SESSION_INVALID,
                        Outcome.DENIED, op=msg.op, reason=exc.reason.value)
            await self._send_error(msg.seq, "session_expired" if expired else "session_invalid",
                                   "Your session is no longer valid. Please log in again.")
            self._end_session()
            self.closing = True
            return

        # (4) Authorise using the op from the authenticated header (payload still unparsed)
        try:
            op = Op(msg.op)
        except ValueError:
            op = None
        if op is None or op not in CLIENT_SECURE_OPS:
            self._audit(AuditEvent.ACCESS_DENIED, Outcome.DENIED, op=msg.op, reason="unknown_operation")
            await self._send_error(msg.seq, "bad_request", "Unknown operation.")
            return
        decision = rbac.authorize(self.info.role, op)
        if not decision:
            self._audit(AuditEvent.ACCESS_DENIED, Outcome.DENIED, op=op, permission=decision.permission,
                        reason=decision.reason)
            if self.upload is not None and op is Op.UPLOAD_CHUNK:
                await self._abort_upload("permission_lost")
            await self._send_error(msg.seq, "forbidden", "You do not have permission for this operation.")
            return

        # (5) Parse the payload, then run the handler
        try:
            if op in RAW_PAYLOAD_OPS:
                data: Any = msg.payload
            else:
                data = decode_json(msg.payload) if msg.payload else {}
            if op not in _NO_GRANT_LOG:
                resource = data.get("name") if isinstance(data, dict) and isinstance(data.get("name"), str) else None
                text = data.get("text") if op is Op.SEND_MESSAGE and isinstance(data, dict) else None
                self._audit(AuditEvent.ACCESS_GRANTED, Outcome.SUCCESS, op=op,
                            permission=decision.permission, resource=resource,
                            reason=decision.reason if decision.permission is None else None,
                            action=data.get("action") if op is Op.MANAGE_USERS else None,
                            chars=len(text) if isinstance(text, str) else None)   # length only, never content
            await self.handlers[op](msg.seq, data)
        except RequestError as exc:
            await self._send_error(msg.seq, exc.code, exc.message)
        except ValueError:
            await self._send_error(msg.seq, "bad_request", "Malformed request payload.")
        except ValidationError as exc:
            await self._send_error(msg.seq, "bad_request", str(exc))
        except (UserNotFoundError, ResourceNotFoundError) as exc:
            await self._send_error(msg.seq, "not_found", str(exc))
        except (UserExistsError, ResourceExistsError, LastAdminError) as exc:
            await self._send_error(msg.seq, "conflict", str(exc))
        except UploadLimitError as exc:
            await self._send_error(msg.seq, "too_large", str(exc))

    async def _security_failure(self, exc: ce.CryptoError) -> None:
        try:
            event = AuditEvent(exc.audit_event)
        except ValueError:
            event = AuditEvent.INTEGRITY_FAILURE
        self.security_failures += 1
        self._audit(event, Outcome.FAILURE, rejected_seq=exc.seq, failures=self.security_failures,
                    reason=type(exc).__name__)
        if self.upload is not None:
            # An unverifiable message during an upload: the file can't be trusted, so drop it
            name = self.upload.name
            await self._abort_upload("message_failed_verification")
            self._audit(AuditEvent.FILE_INTEGRITY_FAILURE, Outcome.FAILURE, resource=name,
                        reason="upload_aborted_in_transit")
        code = {"REPLAY_DETECTED": "replay_detected", "STALE_TIMESTAMP": "stale_message"}.get(
            exc.audit_event, "integrity_failure")
        await self._send_error(None, code, "Message rejected.", rejected_seq=exc.seq)

        if self.security_failures >= MAX_SECURITY_FAILURES and self.session_id is not None:
            await asyncio.to_thread(self.st.sessions.revoke, self.session_id, SessionInvalidReason.REVOKED)
            self._audit(AuditEvent.SESSION_REVOKED, Outcome.FAILURE, reason="too_many_security_failures")
            self._end_session()
            self.closing = True

    async def _abort_upload(self, reason: str) -> None:
        if self.upload is not None:
            name = self.upload.name
            self.upload.abort()
            self.upload = None
            self._audit(AuditEvent.UPLOAD_ABORTED, Outcome.INFO, resource=name, reason=reason)

    # -- payload helpers -----------------------------------------------------
    @staticmethod
    def _str(data: dict[str, Any], key: str, *, max_len: int = 256) -> str:
        v = data.get(key)
        if not isinstance(v, str) or not v or len(v) > max_len:
            raise RequestError("bad_request", f"'{key}' must be a non-empty string")
        return v

    @staticmethod
    def _int(data: dict[str, Any], key: str, *, lo: int, hi: int, default: int | None = None) -> int:
        v = data.get(key, default)
        if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
            raise RequestError("bad_request", f"'{key}' must be an integer between {lo} and {hi}")
        return v

    # -- session-level handlers --------------------------------------------
    async def _h_ping(self, seq: int, data: Any) -> None:
        await self._reply(seq, {"pong": True, "server_time_ms": _now_ms()})

    async def _h_whoami(self, seq: int, data: Any) -> None:
        i = self.info
        await self._reply(seq, {"username": i.username, "role": i.role.value, "expires_at": int(i.expires_at),
                                "permissions": sorted(p.value for p in rbac.permissions_for(i.role))})

    async def _h_logout(self, seq: int, data: Any) -> None:
        await asyncio.to_thread(self.st.sessions.revoke, self.session_id, SessionInvalidReason.REVOKED)
        self._audit(AuditEvent.LOGOUT, Outcome.SUCCESS)
        await self._reply(seq, {"logged_out": True})
        self._end_session()
        self.closing = True

    async def _h_send_message(self, seq: int, data: Any) -> None:
        text = self._str(data, "text", max_len=MAX_MESSAGE_CHARS)
        # The digest goes back to the sender as an end-to-end receipt. Only the
        # length was logged (in ACCESS_GRANTED); neither text nor digest is.
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        await self._reply(seq, {"received_chars": len(text), "sha256": digest, "server_time_ms": _now_ms()})

    # -- resources -----------------------------------------------------------
    async def _h_list_resources(self, seq: int, data: Any) -> None:
        recs = await asyncio.to_thread(self.st.files.list_resources)
        names = {u.user_id: u.username for u in await asyncio.to_thread(self.st.users.list_users)}
        await self._reply(seq, {"resources": [
            {"name": r.name, "size": r.size_bytes, "sha256": r.sha256, "created_at": int(r.created_at),
             "owner": names.get(r.owner_id)} for r in recs]})

    async def _h_read_resource(self, seq: int, data: Any) -> None:
        name = self._str(data, "name")
        rec, chunks = await asyncio.to_thread(self.st.files.read, name)
        await self._reply(seq, {"name": rec.name, "size": rec.size_bytes, "sha256": rec.sha256,
                                "chunk_bytes": self.s.file_chunk_bytes})
        sent, end = 0, object()
        try:
            while True:
                chunk = await asyncio.to_thread(next, chunks, end)
                if chunk is end:
                    break
                await self._send_secure(Op.DOWNLOAD_CHUNK, chunk)
                sent += 1
        except ce.FileIntegrityError:
            self._audit(AuditEvent.FILE_INTEGRITY_FAILURE, Outcome.FAILURE, resource=name,
                        reason="stored_file_failed_verification", chunks=sent)
            await self._send_error(seq, "file_corrupted", "The stored file failed its integrity check.")
            return
        await self._send_secure(Op.DOWNLOAD_END, encode_json(
            {"ok": True, "re": seq, "data": {"name": rec.name, "size": rec.size_bytes,
                                              "sha256": rec.sha256, "chunks": sent}}))

    async def _h_upload_begin(self, seq: int, data: Any) -> None:
        if self.upload is not None:
            raise RequestError("conflict", "An upload is already in progress on this connection.")
        name = self._str(data, "name", max_len=128)
        size = self._int(data, "size", lo=0, hi=2**63 - 1)   # storage enforces MAX_UPLOAD_BYTES -> too_large
        self.upload = await asyncio.to_thread(self.st.files.begin_upload, name, self.info.user_id, size)
        self.upload_chunks = 0
        await self._reply(seq, {"name": name, "chunk_bytes": self.s.file_chunk_bytes})

    async def _h_upload_chunk(self, seq: int, chunk: bytes) -> None:
        if self.upload is None:
            raise RequestError("bad_request", "No upload in progress.")
        if len(chunk) > self.s.file_chunk_bytes:
            await self._abort_upload("chunk_too_large")
            raise RequestError("too_large", "Chunk larger than the negotiated chunk size.")
        try:
            # Tag already verified in step 2, so only authenticated bytes reach the disk
            await asyncio.to_thread(self.upload.write, chunk)
        except UploadLimitError:
            name, self.upload = self.upload.name, None   # write() has already aborted it
            self._audit(AuditEvent.UPLOAD_ABORTED, Outcome.FAILURE, resource=name, reason="exceeds_declared_size")
            raise
        self.upload_chunks += 1
        await self._reply(seq, {"received": self.upload.received})

    async def _h_upload_commit(self, seq: int, data: Any) -> None:
        if self.upload is None:
            raise RequestError("bad_request", "No upload in progress.")
        sha = data.get("sha256")
        if not isinstance(sha, str) or not _SHA256_RE.fullmatch(sha):
            raise RequestError("bad_request", "'sha256' must be 64 hex characters")
        up, self.upload = self.upload, None
        try:
            rec = await asyncio.to_thread(up.commit, sha)
        except UploadVerificationError:
            self._audit(AuditEvent.FILE_INTEGRITY_FAILURE, Outcome.FAILURE, resource=up.name,
                        reason="size_or_sha256_mismatch", size=up.received)
            raise RequestError("upload_failed", "Upload rejected: size or SHA-256 did not match.") from None
        self._audit(AuditEvent.UPLOAD_COMPLETED, Outcome.SUCCESS, resource=rec.name, size=rec.size_bytes,
                    sha256=rec.sha256, chunks=self.upload_chunks)
        await self._reply(seq, {"name": rec.name, "size": rec.size_bytes, "sha256": rec.sha256})

    async def _h_upload_abort(self, seq: int, data: Any) -> None:
        await self._abort_upload("client_request")
        await self._reply(seq, {"aborted": True})

    async def _h_delete_resource(self, seq: int, data: Any) -> None:
        name = self._str(data, "name")
        rec = await asyncio.to_thread(self.st.files.delete, name)
        self._audit(AuditEvent.RESOURCE_DELETED, Outcome.SUCCESS, resource=rec.name, size=rec.size_bytes)
        await self._reply(seq, {"deleted": rec.name})

    # -- audit ---------------------------------------------------------------
    async def _h_view_audit_logs(self, seq: int, data: Any) -> None:
        limit = self._int(data, "limit", lo=1, hi=MAX_AUDIT_VIEW, default=100)
        event = data.get("event")
        if event is not None:
            try:
                event = AuditEvent(event).value
            except ValueError:
                raise RequestError("bad_request", "Unknown audit event type.") from None
        check = await asyncio.to_thread(self.audit.verify)
        events = await asyncio.to_thread(self.audit.tail, limit, event)
        await self._reply(seq, {"chain_ok": check.ok, "chain_problem": check.problem,
                                "records_total": check.records, "events": events})

    # -- user management -------------------------------------------------------
    async def _target_user(self, data: dict[str, Any]):
        if isinstance(data.get("user_id"), int) and not isinstance(data.get("user_id"), bool):
            return await asyncio.to_thread(self.st.users.get_user, data["user_id"])
        return await asyncio.to_thread(self.st.users.get_user_by_name, self._str(data, "username", max_len=64))

    async def _h_manage_users(self, seq: int, data: Any) -> None:
        action = data.get("action")
        users = self.st.users

        if action == "list":
            rows = await asyncio.to_thread(users.list_users)
            await self._reply(seq, {"users": [
                {"user_id": u.user_id, "username": u.username, "role": u.role.value,
                 "active": u.is_active, "created_at": int(u.created_at)} for u in rows]})
            return

        if action == "enroll":
            username = self._str(data, "username", max_len=64)
            password = self._str(data, "password", max_len=2048)
            role = self._str(data, "role", max_len=32)
            data.pop("password", None)
            user = await asyncio.to_thread(users.enroll_user, username, password, role)
            del password
            self._audit(AuditEvent.USER_ENROLLED, Outcome.SUCCESS, target_user_id=user.user_id,
                        target_username=user.username, new_role=user.role)
            await self._reply(seq, {"user_id": user.user_id, "username": user.username, "role": user.role.value})
            return

        target = await self._target_user(data)
        common = {"target_user_id": target.user_id, "target_username": target.username}

        if action in ("disable", "enable"):
            if action == "disable" and target.user_id == self.info.user_id:
                raise RequestError("bad_request", "You cannot disable your own account.")
            revoked = await asyncio.to_thread(users.set_active, target.user_id, action == "enable")
            self._audit(AuditEvent.USER_DISABLED if action == "disable" else AuditEvent.USER_ENABLED,
                        Outcome.SUCCESS, revoked_sessions=len(revoked), **common)
            await self._reply(seq, {"user_id": target.user_id, "active": action == "enable",
                                    "revoked_sessions": len(revoked)})
        elif action == "set_role":
            new_role = self._str(data, "role", max_len=32)
            updated = await asyncio.to_thread(users.set_role, target.user_id, new_role)
            self._audit(AuditEvent.ROLE_CHANGED, Outcome.SUCCESS, old_role=target.role, new_role=updated.role,
                        **common)
            await self._reply(seq, {"user_id": updated.user_id, "role": updated.role.value})
        elif action == "reset_password":
            password = self._str(data, "password", max_len=2048)
            data.pop("password", None)
            revoked = await asyncio.to_thread(users.reset_password, target.user_id, password)
            del password
            self._audit(AuditEvent.PASSWORD_RESET, Outcome.SUCCESS, revoked_sessions=len(revoked), **common)
            await self._reply(seq, {"user_id": target.user_id, "revoked_sessions": len(revoked)})
        else:
            raise RequestError("bad_request",
                               "action must be one of: list, enroll, disable, enable, set_role, reset_password")


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------
async def serve(settings: Settings) -> None:
    settings.ensure_runtime_dirs()
    storage = Storage.open(settings)
    audit = AuditLogger(settings.audit_log_path, settings.audit_hmac_key)
    try:
        stale = storage.sessions.revoke_all(SessionInvalidReason.SERVER_RESTART)
        storage.files.cleanup_stale_uploads()
        if not audit.startup_check.ok:
            log.critical("AUDIT LOG CHAIN BROKEN: %s", audit.startup_check.problem)
        if not storage.users.has_admin():
            log.warning("No active Admin exists. Create one with: python server.py --init-admin")

        server = LabServer(settings, storage, audit)
        srv = await server.start()
        audit.log(AuditEvent.SERVER_START, outcome=Outcome.INFO, revoked_sessions=stale,
                  last_seq=audit.startup_check.last_seq)
        addrs = ", ".join(str(s.getsockname()[:2]) for s in srv.sockets)
        log.info("listening on %s (TLS 1.3 only)", addrs)

        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop.set)
            except (NotImplementedError, RuntimeError):
                pass   # Windows: Ctrl+C raises KeyboardInterrupt instead
        try:
            await stop.wait()
        finally:
            await server.shutdown(srv)
    finally:
        audit.log(AuditEvent.SERVER_STOP, outcome=Outcome.INFO, last_seq=audit.last_seq + 1)
        audit.close()
        storage.close()


def init_admin(settings: Settings) -> int:
    settings.ensure_runtime_dirs()
    storage = Storage.open(settings)
    audit = AuditLogger(settings.audit_log_path, settings.audit_hmac_key)
    try:
        if storage.users.has_admin():
            print("An active Admin already exists. Use MANAGE_USERS from an Admin session instead.",
                  file=sys.stderr)
            return 1
        username = input("Admin username: ").strip()
        for _ in range(3):
            pw1 = getpass.getpass("Password (min 12 chars): ")
            pw2 = getpass.getpass("Repeat password: ")
            if pw1 != pw2:
                print("Passwords do not match.", file=sys.stderr)
                continue
            try:
                user = storage.users.enroll_user(username, pw1, Role.ADMIN)
            except (ValidationError, UserExistsError) as exc:
                print(f"Error: {exc}", file=sys.stderr)
                continue
            finally:
                del pw1, pw2
            audit.log(AuditEvent.USER_ENROLLED, outcome=Outcome.SUCCESS, target_user_id=user.user_id,
                      target_username=user.username, new_role=user.role, reason="init_admin_console")
            print(f"Created Admin '{user.username}'.")
            return 0
        return 1
    finally:
        audit.close()
        storage.close()


def main() -> int:
    p = argparse.ArgumentParser(description="Secure Lab Access server")
    p.add_argument("--env-file", type=Path, default=DEFAULT_ENV_FILE)
    p.add_argument("--init-admin", action="store_true", help="create the first Admin account and exit")
    args = p.parse_args()

    if os.name == "posix":
        os.umask(0o077)   # every file the server creates is private to its OS user
    try:
        settings = load_settings(args.env_file)
    except ConfigError as exc:
        print(exc, file=sys.stderr)
        return 1
    logging.basicConfig(level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    if args.init_admin:
        return init_admin(settings)
    try:
        asyncio.run(serve(settings))
    except KeyboardInterrupt:
        pass
    except ConfigError as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
