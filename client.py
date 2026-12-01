"""Secure Lab Access client: interactive shell and async library.

Interactive:
    python client.py                       # settings from .env (only the client keys are needed)
    python client.py --user alice          # log in straight away
    python client.py --host 10.0.0.5 --port 8443 --ca certs/ca.crt --server-name lab-gw.local

Library (used by the Step 5 tests and benchmark):
    async with LabClient(ClientConfig.load()) as c:
        await c.login("alice", password)
        await c.upload("results.csv")
        await c.download("results.csv", "copy.csv")

Client-side security rules:
  * TLS 1.3 only. The ONLY trusted CA is the lab's ca.crt (system CAs are not
    loaded), and the server's hostname is checked against the certificate.
  * Every server message must pass SecureChannel.open() (tag, replay,
    timestamp) and answer the request just sent (`re` == our seq). A failed
    check closes the connection; the client never tries to recover from a
    message it can't verify.
  * Passwords are only ever read with getpass. They can't be passed as
    command arguments, which would leave them in shell history.
  * Downloads go to a private temp file. It is renamed to the destination
    only after the size and SHA-256 match what the server announced.
    Otherwise it is deleted.

The client needs only SERVER_HOST, SERVER_PORT, TLS_CA_FILE, TLS_SERVER_NAME
(and optionally MAX_CLOCK_SKEW_SECONDS) from .env. It never needs the server's
secret keys.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import cmd
import contextlib
import getpass
import hashlib
import hmac
import os
import re
import secrets
import shlex
import ssl
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from dotenv import dotenv_values

import crypto_engine as ce
from protocol import FRAME_PLAIN, FRAME_SECURE, Op, ProtocolError, decode_json, encode_json, read_frame, write_frame

PROJECT_ROOT = Path(__file__).resolve().parent
Progress = Callable[[int, int], None]

_PRE_LOGIN_MAX_FRAME = 64 * 1024
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._() -]{0,127}$")   # same rule the server uses
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ROLES = ("Researcher", "Lab_Manager", "Admin")


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------
class ClientError(Exception):
    """Local problem: not connected, file missing, verification failed, ..."""


class ServerError(ClientError):
    """The server answered with an authenticated ERROR message."""

    def __init__(self, code: str, message: str, body: Mapping[str, Any] | None = None) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message
        self.body = dict(body or {})


class SecurityError(ClientError):
    """A server message failed verification or broke the protocol. The connection was closed."""


# ---------------------------------------------------------------------------
# Configuration (client side only, no server secrets)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ClientConfig:
    host: str = "127.0.0.1"
    port: int = 8443
    ca_file: Path = PROJECT_ROOT / "certs/ca.crt"
    server_name: str = "localhost"
    max_clock_skew_s: int = 30
    timeout_s: float = 30.0

    @classmethod
    def load(cls, env_file: Path | None = PROJECT_ROOT / ".env", **overrides: Any) -> "ClientConfig":
        """Read the four client keys from .env, let environment variables
        override them, then apply any non-None keyword overrides."""
        values: dict[str, Any] = {}
        if env_file is not None and Path(env_file).is_file():
            values.update({k: v for k, v in dotenv_values(env_file).items() if v})
        values.update({k: v for k, v in os.environ.items() if k in {
            "SERVER_HOST", "SERVER_PORT", "TLS_CA_FILE", "TLS_SERVER_NAME", "MAX_CLOCK_SKEW_SECONDS"} and v})

        ca = Path(values.get("TLS_CA_FILE", "certs/ca.crt")).expanduser()
        cfg = {
            "host": values.get("SERVER_HOST", cls.host),
            "port": int(values.get("SERVER_PORT", cls.port)),
            "ca_file": ca if ca.is_absolute() else PROJECT_ROOT / ca,
            "server_name": values.get("TLS_SERVER_NAME", cls.server_name),
            "max_clock_skew_s": int(values.get("MAX_CLOCK_SKEW_SECONDS", cls.max_clock_skew_s)),
        }
        cfg.update({k: v for k, v in overrides.items() if v is not None})
        cfg["ca_file"] = Path(cfg["ca_file"])
        return cls(**cfg)


@dataclass(frozen=True)
class LoginInfo:
    username: str
    role: str
    permissions: tuple[str, ...]
    expires_at: int
    chunk_bytes: int
    max_frame_bytes: int
    clock_skew_ms: int          # server clock minus local clock, measured at login


def _safe_local_name(name: object) -> str:
    """Don't trust the server for local file names, even though it validates them too."""
    if not isinstance(name, str) or not _SAFE_NAME_RE.fullmatch(name) or ".." in name or Path(name).name != name:
        raise SecurityError("server sent an unsafe resource name")
    return name


# ---------------------------------------------------------------------------
# Async library
# ---------------------------------------------------------------------------
class LabClient:
    def __init__(self, config: ClientConfig) -> None:
        self.config = config
        self._r: asyncio.StreamReader | None = None
        self._w: asyncio.StreamWriter | None = None
        self._ch: ce.SecureChannel | None = None
        self.info: LoginInfo | None = None
        self.tls_version: str | None = None
        self.tls_cipher: str | None = None

    # -- connection ------------------------------------------------------
    def _ssl_context(self) -> ssl.SSLContext:
        if not self.config.ca_file.is_file():
            raise ClientError(f"CA certificate not found: {self.config.ca_file}")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)        # CERT_REQUIRED + check_hostname
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(cafile=self.config.ca_file)  # trust only the lab CA
        return ctx

    async def connect(self) -> None:
        if self.connected:
            return
        try:
            self._r, self._w = await asyncio.wait_for(
                asyncio.open_connection(self.config.host, self.config.port, ssl=self._ssl_context(),
                                        server_hostname=self.config.server_name),
                self.config.timeout_s)
        except ssl.SSLCertVerificationError as exc:
            raise SecurityError(f"server certificate rejected: {exc.verify_message}") from None
        except (OSError, asyncio.TimeoutError) as exc:
            raise ClientError(f"cannot connect to {self.config.host}:{self.config.port}: {exc}") from None
        sslobj = self._w.get_extra_info("ssl_object")
        self.tls_version, self.tls_cipher = sslobj.version(), sslobj.cipher()[0]

    @property
    def connected(self) -> bool:
        return self._w is not None and not self._w.is_closing()

    @property
    def logged_in(self) -> bool:
        return self._ch is not None and self.connected

    async def close(self) -> None:
        """Close the connection and forget the session keys. The server revokes the session."""
        self._ch = None
        self.info = None
        w, self._w, self._r = self._w, None, None
        if w is not None:
            w.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(w.wait_closed(), 3)

    async def __aenter__(self) -> "LabClient":
        await self.connect()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    # -- before login ------------------------------------------------------
    async def _plain_request(self, obj: dict[str, Any]) -> dict[str, Any]:
        await self.connect()
        if self._ch is not None:
            raise ClientError("already logged in on this connection")
        await write_frame(self._w, FRAME_PLAIN, encode_json(obj))
        obj.clear()   # drop the password from this dict
        ftype, body = await self._read(_PRE_LOGIN_MAX_FRAME)
        if ftype != FRAME_PLAIN:
            await self.close()
            raise SecurityError("unexpected encrypted frame before login")
        return decode_json(body)

    async def login(self, username: str, password: str) -> LoginInfo:
        sent_at = time.time_ns() // 1_000_000
        reply = await self._plain_request({"op": Op.LOGIN.value, "username": username, "password": password})
        del password
        if not reply.get("ok"):
            raise ServerError(reply.get("error", "auth_failed"), reply.get("message", "Authentication failed."), reply)
        try:
            sid = base64.b64decode(reply.pop("session_id"), validate=True)
            key = base64.b64decode(reply.pop("session_key"), validate=True)
            self._ch = ce.SecureChannel(sid, key, is_server=False,
                                        max_clock_skew_ms=self.config.max_clock_skew_s * 1000)
        except (KeyError, ValueError, TypeError):
            await self.close()
            raise SecurityError("malformed login response") from None
        del key
        now = time.time_ns() // 1_000_000
        self.info = LoginInfo(
            username=reply["username"], role=reply["role"], permissions=tuple(reply.get("permissions", ())),
            expires_at=int(reply["expires_at"]), chunk_bytes=int(reply["chunk_bytes"]),
            max_frame_bytes=int(reply["max_frame_bytes"]),
            clock_skew_ms=int(reply["server_time_ms"]) - (sent_at + now) // 2,
        )
        return self.info

    async def enroll(self, username: str, password: str) -> dict[str, Any]:
        """Self-enroll as a Researcher (only works if the server has ALLOW_SELF_ENROLLMENT=true)."""
        reply = await self._plain_request({"op": Op.ENROLL.value, "username": username, "password": password})
        del password
        if not reply.get("ok"):
            raise ServerError(reply.get("error", "error"), reply.get("message", "Enrollment failed."), reply)
        return reply

    # -- low level (also used by tests to tamper or replay frames) -----------
    def _require_session(self) -> ce.SecureChannel:
        if not self.logged_in:
            raise ClientError("not logged in")
        return self._ch

    def seal_frame(self, op: str, payload: bytes = b"") -> bytes:
        """Build an envelope without sending it. Its seq is self.last_sent_seq."""
        return self._require_session().seal(op, payload)

    @property
    def last_sent_seq(self) -> int:
        return self._ch.last_sent_seq if self._ch else 0

    async def send_frame(self, frame: bytes, ftype: int = FRAME_SECURE) -> None:
        if not self.connected:
            raise ClientError("not connected")
        await write_frame(self._w, ftype, frame)

    async def _read(self, max_body: int) -> tuple[int, bytes]:
        try:
            return await asyncio.wait_for(read_frame(self._r, max_body), self.config.timeout_s)
        except asyncio.IncompleteReadError:
            await self.close()
            raise ClientError("connection closed by server") from None
        except asyncio.TimeoutError:
            await self.close()
            raise ClientError("timed out waiting for the server") from None
        except ProtocolError as exc:
            await self.close()
            raise SecurityError(f"protocol violation from server: {exc}") from None

    async def recv_message(self) -> ce.OpenedMessage:
        """Read and verify one server message. Any failure closes the connection."""
        ch = self._require_session()
        ftype, body = await self._read(self.info.max_frame_bytes + 1024)
        if ftype == FRAME_PLAIN:
            await self.close()
            raise SecurityError("server sent an unencrypted message after login")
        try:
            return ch.open(body)
        except ce.CryptoError as exc:
            await self.close()
            raise SecurityError(f"server message failed verification ({exc.audit_event})") from None

    async def _response(self, msg: ce.OpenedMessage, seq: int, ok_ops: tuple[str, ...] = ("RESPONSE",)) -> dict:
        try:
            body = decode_json(msg.payload)
        except ValueError:
            await self.close()
            raise SecurityError("server sent a malformed response") from None
        if msg.op == Op.ERROR.value:
            code = str(body.get("error", "error"))
            if code in ("session_expired", "session_invalid"):
                await self.close()            # the server closes its side too
            raise ServerError(code, str(body.get("message", "")), body)
        if msg.op not in ok_ops or body.get("re") != seq:
            await self.close()
            raise SecurityError(f"unexpected {msg.op} (not a reply to request #{seq})")
        return body.get("data", {})

    async def request(self, op: Op | str, obj: dict[str, Any] | None = None, *, raw: bytes | None = None) -> dict:
        """Send one request and return the `data` of its verified RESPONSE."""
        op = op.value if isinstance(op, Op) else op
        payload = raw if raw is not None else (encode_json(obj) if obj is not None else b"")
        frame = self.seal_frame(op, payload)
        seq = self.last_sent_seq
        await self.send_frame(frame)
        return await self._response(await self.recv_message(), seq)

    # -- session -------------------------------------------------------------
    async def ping(self) -> float:
        """Round-trip time in milliseconds."""
        t0 = time.perf_counter()
        await self.request(Op.PING)
        return (time.perf_counter() - t0) * 1000

    async def whoami(self) -> dict:
        return await self.request(Op.WHOAMI)

    async def logout(self) -> None:
        try:
            await self.request(Op.LOGOUT)
        finally:
            await self.close()

    async def send_message(self, text: str) -> dict:
        data = await self.request(Op.SEND_MESSAGE, {"text": text})
        if not hmac.compare_digest(str(data.get("sha256", "")), hashlib.sha256(text.encode("utf-8")).hexdigest()):
            await self.close()
            raise SecurityError("server's message receipt does not match what was sent")
        return data

    # -- resources -------------------------------------------------------------
    async def list_resources(self) -> list[dict]:
        return (await self.request(Op.LIST_RESOURCES))["resources"]

    async def delete(self, name: str) -> dict:
        return await self.request(Op.DELETE_RESOURCE, {"name": name})

    async def upload(self, path: str | Path, name: str | None = None, *, progress: Progress | None = None) -> dict:
        p = Path(path)
        if not p.is_file():
            raise ClientError(f"not a file: {p}")
        size = p.stat().st_size
        name = name or p.name
        begin = await self.request(Op.UPLOAD_BEGIN, {"name": name, "size": size})
        chunk_bytes = min(int(begin["chunk_bytes"]), self.info.chunk_bytes)
        sha, sent = hashlib.sha256(), 0
        try:
            with open(p, "rb") as fh:
                while chunk := fh.read(chunk_bytes):
                    sha.update(chunk)
                    await self.request(Op.UPLOAD_CHUNK, raw=chunk)
                    sent += len(chunk)
                    if progress:
                        progress(sent, size)
            if sent != size:
                raise ClientError("file changed while it was being uploaded")
            return await self.request(Op.UPLOAD_COMMIT, {"sha256": sha.hexdigest()})
        except (ClientError, asyncio.CancelledError):
            # Tell the server to drop the partial upload if the connection is still usable
            if self.logged_in:
                with contextlib.suppress(ClientError, OSError):
                    await self.request(Op.UPLOAD_ABORT)
            raise

    async def download(self, name: str, dest: str | Path | None = None, *, overwrite: bool = False,
                       progress: Progress | None = None) -> Path:
        safe = _safe_local_name(name)
        target = Path(dest) if dest else Path.cwd()
        if target.is_dir():
            target = target / safe
        if target.exists() and not overwrite:
            raise ClientError(f"{target} already exists (use overwrite)")

        frame = self.seal_frame(Op.READ_RESOURCE.value, encode_json({"name": name}))
        seq = self.last_sent_seq
        await self.send_frame(frame)
        head = await self._response(await self.recv_message(), seq)
        size, expected = head.get("size"), head.get("sha256")
        if not isinstance(size, int) or size < 0 or not isinstance(expected, str) or not _SHA256_RE.fullmatch(expected):
            await self.close()
            raise SecurityError("malformed download header")

        tmp = target.parent / f".{target.name}.{secrets.token_hex(4)}.part"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        sha, got, done = hashlib.sha256(), 0, False
        try:
            with os.fdopen(fd, "wb") as fh:
                while True:
                    msg = await self.recv_message()
                    if msg.op == Op.DOWNLOAD_CHUNK.value:
                        got += len(msg.payload)
                        if got > size:
                            await self.close()
                            raise SecurityError("server sent more data than it announced")
                        sha.update(msg.payload)
                        fh.write(msg.payload)
                        if progress:
                            progress(got, size)
                    else:
                        end = await self._response(msg, seq, ok_ops=(Op.DOWNLOAD_END.value,))
                        break
                fh.flush()
                os.fsync(fh.fileno())
            digest = sha.hexdigest()
            if got != size or not hmac.compare_digest(digest, expected) or end.get("sha256") != expected:
                raise ClientError("download failed SHA-256 verification and was discarded")
            os.replace(tmp, target)
            done = True
            return target
        finally:
            if not done:
                tmp.unlink(missing_ok=True)

    # -- audit and users -------------------------------------------------------
    async def audit_logs(self, limit: int = 50, event: str | None = None) -> dict:
        body: dict[str, Any] = {"limit": limit}
        if event:
            body["event"] = event
        return await self.request(Op.VIEW_AUDIT_LOGS, body)

    async def manage_users(self, action: str, **fields: Any) -> dict:
        return await self.request(Op.MANAGE_USERS, {"action": action, **fields})


# ---------------------------------------------------------------------------
# Interactive shell
# ---------------------------------------------------------------------------
def _human(n: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GiB"


class _ProgressBar:
    def __init__(self, label: str) -> None:
        self.label, self.t0, self.last = label, time.perf_counter(), 0.0

    def __call__(self, done: int, total: int) -> None:
        now = time.perf_counter()
        if now - self.last < 0.1 and done < total:
            return
        self.last = now
        pct = 100 if total == 0 else done * 100 // total
        bar = "#" * (pct // 4) + "." * (25 - pct // 4)
        rate = done / max(now - self.t0, 1e-6)
        sys.stderr.write(f"\r  {self.label} [{bar}] {pct:3d}%  {_human(done)}/{_human(total)}  {_human(rate)}/s ")
        sys.stderr.flush()

    def finish(self) -> None:
        sys.stderr.write("\n")


def _read_new_password(prompt: str = "New password") -> str | None:
    pw1 = getpass.getpass(f"{prompt} (min 12 chars): ")
    pw2 = getpass.getpass("Repeat: ")
    if pw1 != pw2:
        print("Passwords do not match.")
        return None
    return pw1


class LabShell(cmd.Cmd):
    intro = "Secure Lab Access client. Type 'help' for commands, 'login <username>' to start."

    def __init__(self, client: LabClient, loop: asyncio.AbstractEventLoop) -> None:
        super().__init__()
        self.client = client
        self.loop = loop
        self._update_prompt()

    # -- plumbing ------------------------------------------------------------
    def _update_prompt(self) -> None:
        info = self.client.info
        if self.client.logged_in and info:
            mins = max(0, int(info.expires_at - time.time()) // 60)
            self.prompt = f"{info.username}@lab ({info.role}, {mins}m left)> "
        else:
            self.prompt = "lab (not logged in)> "

    def postcmd(self, stop: bool, line: str) -> bool:
        self._update_prompt()
        return stop

    def emptyline(self) -> bool:
        return False

    def default(self, line: str) -> None:
        print(f"Unknown command: {line.split()[0]}. Type 'help'.")

    def _run(self, coro: Any) -> Any:
        """Run one client call. Errors are printed rather than raised."""
        task = self.loop.create_task(coro)
        try:
            return self.loop.run_until_complete(task)
        except KeyboardInterrupt:
            task.cancel()
            with contextlib.suppress(BaseException):
                self.loop.run_until_complete(task)
            self.loop.run_until_complete(self.client.close())
            print("\nInterrupted. Connection closed for safety; log in again.")
        except SecurityError as exc:
            print(f"SECURITY: {exc}. Connection closed.")
        except ServerError as exc:
            print(f"Error [{exc.code}]: {exc.message}")
            if exc.code in ("session_expired", "session_invalid"):
                print("Log in again to continue.")
        except ClientError as exc:
            print(f"Error: {exc}")
        except (OSError, ssl.SSLError) as exc:
            self.loop.run_until_complete(self.client.close())
            print(f"Connection error: {exc}")
        return None

    def _need_login(self) -> bool:
        if not self.client.logged_in:
            print("Not logged in. Use: login <username>")
            return False
        return True

    @staticmethod
    def _split(arg: str) -> list[str] | None:
        try:
            return shlex.split(arg)
        except ValueError as exc:
            print(f"Cannot parse arguments: {exc}")
            return None

    # -- session commands -------------------------------------------------------
    def do_login(self, arg: str) -> None:
        """login <username>     Log in (the password is asked for and never echoed)."""
        if self.client.logged_in:
            print("Already logged in. Use 'logout' first.")
            return
        username = arg.strip() or input("Username: ").strip()
        password = getpass.getpass("Password: ")
        info = self._run(self.client.login(username, password))
        del password
        if info is None:
            return
        print(f"Welcome {info.username}. Role: {info.role}. Permissions: {', '.join(info.permissions) or 'none'}")
        print(f"Channel: {self.client.tls_version} ({self.client.tls_cipher}) + AES-256-GCM envelopes. "
              f"Session expires in {max(0, info.expires_at - int(time.time())) // 60} min.")
        if abs(info.clock_skew_ms) > self.client.config.max_clock_skew_s * 500:
            print(f"WARNING: your clock differs from the server's by {info.clock_skew_ms / 1000:.1f}s. "
                  "Messages may be rejected as stale; sync your clock (NTP).")

    def do_enroll(self, arg: str) -> None:
        """enroll <username>    Self-enroll as a Researcher (only if the server allows it)."""
        username = arg.strip() or input("Username: ").strip()
        password = _read_new_password("Password")
        if password is None:
            return
        reply = self._run(self.client.enroll(username, password))
        del password
        if reply:
            print(f"Enrolled '{reply['username']}' as {reply['role']}. Now: login {reply['username']}")
        self._run(self.client.close())   # enrollment and login use separate connections

    def do_whoami(self, arg: str) -> None:
        """whoami               Show your user, role, permissions and session expiry."""
        if self._need_login() and (d := self._run(self.client.whoami())):
            left = max(0, d["expires_at"] - int(time.time()))
            print(f"{d['username']}  role={d['role']}  expires in {left // 60}m{left % 60:02d}s")
            print(f"permissions: {', '.join(d['permissions']) or 'none'}")

    def do_ping(self, arg: str) -> None:
        """ping                 Measure round-trip time through TLS + the encrypted envelope."""
        if self._need_login() and (rtt := self._run(self.client.ping())) is not None:
            print(f"pong in {rtt:.1f} ms")

    def do_logout(self, arg: str) -> None:
        """logout               End the session (revoked on the server immediately)."""
        if self._need_login():
            self._run(self.client.logout())
            print("Logged out.")

    # -- messaging and files -------------------------------------------------------
    def do_msg(self, arg: str) -> None:
        """msg <text>           Send an encrypted message. The server returns a SHA-256 receipt, which is checked."""
        if not arg.strip():
            print("Usage: msg <text>")
            return
        if self._need_login() and (d := self._run(self.client.send_message(arg))):
            print(f"Delivered ({d['received_chars']} chars). Receipt verified: sha256 {d['sha256'][:16]}...")

    def do_ls(self, arg: str) -> None:
        """ls                   List resources (needs READ_RESOURCE)."""
        if not self._need_login() or (items := self._run(self.client.list_resources())) is None:
            return
        if not items:
            print("(no resources)")
            return
        print(f"{'NAME':<32} {'SIZE':>10}  {'OWNER':<14} {'UPLOADED (UTC)':<17} SHA-256")
        for r in items:
            when = time.strftime("%Y-%m-%d %H:%M", time.gmtime(r["created_at"]))
            print(f"{r['name']:<32} {_human(r['size']):>10}  {str(r['owner'] or '-'):<14} {when:<17} {r['sha256'][:12]}...")

    def do_upload(self, arg: str) -> None:
        """upload <local-path> [resource-name]    Upload a file (needs UPLOAD_RESOURCE)."""
        parts = self._split(arg)
        if not parts or len(parts) > 2:
            print("Usage: upload <local-path> [resource-name]")
            return
        if not self._need_login():
            return
        bar = _ProgressBar("upload")
        t0 = time.perf_counter()
        d = self._run(self.client.upload(parts[0], parts[1] if len(parts) == 2 else None, progress=bar))
        bar.finish()
        if d:
            print(f"Uploaded '{d['name']}' ({_human(d['size'])}) in {time.perf_counter() - t0:.2f}s, "
                  f"sha256 {d['sha256'][:16]}... verified by server")

    def do_download(self, arg: str) -> None:
        """download <resource-name> [local-path] [--force]    Download and verify (needs READ_RESOURCE)."""
        parts = self._split(arg)
        if parts is None:
            return
        force = "--force" in parts
        parts = [p for p in parts if p != "--force"]
        if not parts or len(parts) > 2:
            print("Usage: download <resource-name> [local-path] [--force]")
            return
        if not self._need_login():
            return
        bar = _ProgressBar("download")
        t0 = time.perf_counter()
        path = self._run(self.client.download(parts[0], parts[1] if len(parts) == 2 else None,
                                              overwrite=force, progress=bar))
        bar.finish()
        if path:
            print(f"Saved {path} in {time.perf_counter() - t0:.2f}s (size and SHA-256 verified)")

    def do_rm(self, arg: str) -> None:
        """rm <resource-name>   Delete a resource (needs DELETE_RESOURCE). Asks for confirmation."""
        parts = self._split(arg)
        if not parts or len(parts) != 1:
            print("Usage: rm <resource-name>")
            return
        if not self._need_login():
            return
        if input(f"Delete '{parts[0]}'? [y/N] ").strip().lower() != "y":
            print("Cancelled.")
            return
        if d := self._run(self.client.delete(parts[0])):
            print(f"Deleted '{d['deleted']}'.")

    # -- audit ---------------------------------------------------------------------
    def do_audit(self, arg: str) -> None:
        """audit [-n N] [--event EVENT]    Show recent audit records (needs VIEW_AUDIT_LOGS)."""
        parts = self._split(arg)
        if parts is None:
            return
        p = argparse.ArgumentParser(prog="audit", add_help=False, exit_on_error=False)
        p.add_argument("-n", type=int, default=25)
        p.add_argument("--event")
        try:
            args = p.parse_args(parts)
        except (argparse.ArgumentError, SystemExit):
            print("Usage: audit [-n N] [--event EVENT]")
            return
        if not self._need_login() or (d := self._run(self.client.audit_logs(args.n, args.event))) is None:
            return
        status = "OK" if d["chain_ok"] else f"BROKEN ({d['chain_problem']})"
        print(f"Hash chain: {status}  -  {d['records_total']} records total, showing {len(d['events'])}")
        for e in d["events"]:
            who = e.get("username") or (f"anon:{e['subject_ref'][:8]}" if e.get("subject_ref") else "-")
            what = " ".join(str(x) for x in (e.get("op"), e.get("resource")) if x)
            det = " ".join(f"{k}={v}" for k, v in (e.get("details") or {}).items())
            print(f"{e['seq']:>6} {e['ts'][5:19].replace('T', ' ')} {e['event']:<22} {e['outcome']:<7} "
                  f"{who:<14} {what:<28} {det}")

    # -- users -----------------------------------------------------------------------
    def do_users(self, arg: str) -> None:
        """users list
users add <username> <role>          (asks for the password; roles: Researcher, Lab_Manager, Admin)
users disable <username>             (revokes their live sessions immediately)
users enable <username>
users role <username> <role>
users passwd <username>              (asks for the new password; revokes their sessions)"""
        parts = self._split(arg)
        if not parts:
            print(self.do_users.__doc__)
            return
        if not self._need_login():
            return
        sub, rest = parts[0], parts[1:]
        if sub == "list" and not rest:
            if (d := self._run(self.client.manage_users("list"))) is not None:
                print(f"{'ID':>4} {'USERNAME':<20} {'ROLE':<12} {'ACTIVE':<7} CREATED (UTC)")
                for u in d["users"]:
                    print(f"{u['user_id']:>4} {u['username']:<20} {u['role']:<12} {'yes' if u['active'] else 'NO':<7} "
                          f"{time.strftime('%Y-%m-%d %H:%M', time.gmtime(u['created_at']))}")
        elif sub == "add" and len(rest) == 2:
            if rest[1] not in ROLES:
                print(f"Role must be one of: {', '.join(ROLES)}")
                return
            pw = _read_new_password()
            if pw is None:
                return
            d = self._run(self.client.manage_users("enroll", username=rest[0], password=pw, role=rest[1]))
            del pw
            if d:
                print(f"Created user #{d['user_id']} '{d['username']}' ({d['role']}).")
        elif sub in ("disable", "enable") and len(rest) == 1:
            if d := self._run(self.client.manage_users(sub, username=rest[0])):
                extra = f", {d['revoked_sessions']} live session(s) revoked" if sub == "disable" else ""
                print(f"User '{rest[0]}' {'disabled' if sub == 'disable' else 'enabled'}{extra}.")
        elif sub == "role" and len(rest) == 2:
            if d := self._run(self.client.manage_users("set_role", username=rest[0], role=rest[1])):
                print(f"User '{rest[0]}' is now {d['role']} (applies on their next request).")
        elif sub == "passwd" and len(rest) == 1:
            pw = _read_new_password()
            if pw is None:
                return
            d = self._run(self.client.manage_users("reset_password", username=rest[0], password=pw))
            del pw
            if d:
                print(f"Password reset; {d['revoked_sessions']} session(s) revoked.")
        else:
            print(self.do_users.__doc__)

    # -- exit ----------------------------------------------------------------------------
    def do_quit(self, arg: str) -> bool:
        """quit                 Log out (if logged in) and exit."""
        if self.client.logged_in:
            self._run(self.client.logout())
        return True

    do_exit = do_quit

    def do_EOF(self, arg: str) -> bool:
        print()
        return self.do_quit(arg)


def main() -> int:
    p = argparse.ArgumentParser(description="Secure Lab Access client")
    p.add_argument("--env-file", type=Path, default=PROJECT_ROOT / ".env")
    p.add_argument("--host")
    p.add_argument("--port", type=int)
    p.add_argument("--ca", type=Path, dest="ca_file", help="lab CA certificate (TLS_CA_FILE)")
    p.add_argument("--server-name", help="name to check in the server certificate (TLS_SERVER_NAME)")
    p.add_argument("--user", help="log in as this user on start")
    args = p.parse_args()

    config = ClientConfig.load(args.env_file, host=args.host, port=args.port,
                               ca_file=args.ca_file, server_name=args.server_name)
    with contextlib.suppress(ImportError):
        import readline  # noqa: F401  (line editing and history where available)

    loop = asyncio.new_event_loop()
    client = LabClient(config)
    shell = LabShell(client, loop)
    try:
        if args.user:
            print(shell.intro)
            shell.intro = None
            shell.onecmd(f"login {args.user}")
            shell.postcmd(False, "")
        while True:
            try:
                shell.cmdloop()
                break
            except KeyboardInterrupt:
                print("^C  (type 'quit' to exit)")
                shell.intro = None
    finally:
        loop.run_until_complete(client.close())
        loop.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
