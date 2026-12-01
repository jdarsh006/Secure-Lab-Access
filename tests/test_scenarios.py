"""Automated proof of the 8 required security scenarios (plus supporting checks).

    pytest -v tests/test_scenarios.py

Every test runs a REAL server (asyncio + TLS 1.3 + AES-256-GCM envelopes) on
an ephemeral localhost port, with its own temporary database, file store,
audit log and certificates. Clients use the real client.py library. Each
scenario checks both the behaviour (what the client sees and what changes on
the server) and the evidence (the audit record).

Scenario map:
    S1 valid access                       test_s1_valid_access
    S2 denied RBAC                        test_s2_rbac_denied, test_rbac_matrix
    S3 wrong password                     test_s3_wrong_password_generic_and_lockout
    S4 tampered ciphertext                test_s4_tampered_ciphertext_rejected_before_execution
    S5 replay attack                      test_s5_replay_rejected
    S6 expired session                    test_s6_expired_session
    S7 corrupted file in transit          test_s7_corrupted_upload_in_transit,
                                          test_s7_corrupted_download_in_transit,
                                          test_s7_upload_hash_mismatch_and_at_rest_corruption
    S8 disabled account, active session   test_s8_disabled_account_with_active_session

No pytest-asyncio needed: each test gets a private event loop that runs both
the server and the clients.
"""
from __future__ import annotations

import asyncio
import base64
import functools
import json
import os
import secrets
import ssl
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import config  # noqa: E402
import crypto_engine as ce  # noqa: E402
import rbac  # noqa: E402
import server as srvmod  # noqa: E402
from audit import AuditLogger  # noqa: E402
from client import ClientConfig, ClientError, LabClient, SecurityError, ServerError  # noqa: E402
from protocol import FRAME_PLAIN, FRAME_SECURE, Op, decode_json, encode_json, write_frame  # noqa: E402
from storage import Role, Storage  # noqa: E402

PASSWORDS = {"admin": "Kestrel-Orbit-71!", "alice": "Maple-Quartz-42!", "bob": "Harbor-Lumen-93!"}
ROLES = {"admin": Role.ADMIN, "alice": Role.RESEARCHER, "bob": Role.LAB_MANAGER}
CHUNK = 16 * 1024
GENERIC = "Authentication failed."


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@pytest.fixture(scope="session")
def certs(tmp_path_factory) -> Path:
    d = tmp_path_factory.mktemp("certs")
    subprocess.run([sys.executable, str(ROOT / "scripts/generate_certs.py"), "--out-dir", str(d), "--force"],
                   check=True, capture_output=True)
    return d


class FakeClock:
    """Wall clock plus an offset, so tests can jump past TTLs and lockouts without sleeping."""

    def __init__(self) -> None:
        self.offset = 0.0

    def __call__(self) -> float:
        return time.time() + self.offset


class Lab:
    def __init__(self, loop, settings, storage, audit, clock, port, certs) -> None:
        self.loop, self.settings, self.storage, self.audit = loop, settings, storage, audit
        self.clock, self.port, self.certs = clock, port, certs
        self.clients: list[LabClient] = []

    def run(self, coro):
        return self.loop.run_until_complete(coro)

    def config(self, **kw) -> ClientConfig:
        base = dict(host="127.0.0.1", port=self.port, ca_file=self.certs / "ca.crt", server_name="localhost")
        base.update(kw)
        return ClientConfig(**base)

    def new_client(self) -> LabClient:
        c = LabClient(self.config())
        self.clients.append(c)
        return c

    async def login(self, user: str) -> LabClient:
        c = self.new_client()
        await c.login(user, PASSWORDS[user])
        return c

    def events(self, event: str | None = None) -> list[dict]:
        out = []
        for line in self.settings.audit_log_path.read_text().splitlines():
            rec = json.loads(line)
            if event is None or rec["event"] == event:
                out.append(rec)
        return out

    def resource_names(self) -> list[str]:
        return [r.name for r in self.storage.files.list_resources()]


@pytest.fixture
def lab(tmp_path: Path, certs: Path):
    loop = asyncio.new_event_loop()
    settings = config.Settings.from_mapping({
        "FILE_ENCRYPTION_KEY": secrets.token_hex(32),
        "AUDIT_HMAC_KEY": secrets.token_hex(32),
        "TLS_CA_FILE": str(certs / "ca.crt"),
        "TLS_CERT_FILE": str(certs / "server.crt"),
        "TLS_KEY_FILE": str(certs / "server.key"),
        "DB_PATH": str(tmp_path / "lab.db"),
        "STORAGE_DIR": str(tmp_path / "files"),
        "AUDIT_LOG_PATH": str(tmp_path / "audit.jsonl"),
        "FILE_CHUNK_BYTES": str(CHUNK),
        "MAX_FRAME_BYTES": "65536",
        "MAX_UPLOAD_BYTES": str(2 * 1024 * 1024),
        # Lowest Argon2id cost config.py accepts (OWASP floor) so the suite stays quick
        "ARGON2_TIME_COST": "2", "ARGON2_MEMORY_COST_KIB": "19456", "ARGON2_PARALLELISM": "1",
    })
    clock = FakeClock()
    storage = Storage.open(settings, clock=clock)
    audit = AuditLogger(settings.audit_log_path, settings.audit_hmac_key)
    for user, pw in PASSWORDS.items():
        storage.users.enroll_user(user, pw, ROLES[user])
    lab_server = srvmod.LabServer(settings, storage, audit)
    server = loop.run_until_complete(lab_server.start("127.0.0.1", 0))
    the_lab = Lab(loop, settings, storage, audit, clock, server.sockets[0].getsockname()[1], certs)
    try:
        yield the_lab
    finally:
        for c in the_lab.clients:
            loop.run_until_complete(c.close())
        loop.run_until_complete(lab_server.shutdown(server, 5))
        audit.close()
        storage.close()
        loop.close()


def async_test(fn):
    """Run an `async def test_x(lab, ...)` on the lab's own event loop."""
    @functools.wraps(fn)
    def wrapper(lab, *args, **kwargs):
        return lab.run(fn(lab, *args, **kwargs))
    return wrapper


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def flip(frame: bytes, index: int) -> bytes:
    b = bytearray(frame)
    b[index] ^= 0x01
    return bytes(b)


async def send_and_read_error(client: LabClient, frame: bytes) -> dict:
    """Send a hand-made frame and return the server's (authenticated) ERROR body."""
    await client.send_frame(frame)
    msg = await client.recv_message()
    assert msg.op == Op.ERROR.value, f"expected ERROR, got {msg.op}"
    return decode_json(msg.payload)


def write_file(tmp: Path, name: str, data: bytes) -> Path:
    p = tmp / name
    p.write_bytes(data)
    return p


# ===========================================================================
# S1 - valid access
# ===========================================================================
@async_test
async def test_s1_valid_access(lab, tmp_path):
    alice = await lab.login("alice")
    assert alice.tls_version == "TLSv1.3"
    assert alice.info.role == "Researcher"

    data = os.urandom(100_000) + b"S1-CANARY" + os.urandom(20_000)
    up = await alice.upload(write_file(tmp_path, "s1.bin", data))
    assert up["size"] == len(data)
    assert [r["name"] for r in await alice.list_resources()] == ["s1.bin"]
    out = await alice.download("s1.bin", tmp_path / "s1-copy.bin")
    assert out.read_bytes() == data
    receipt = await alice.send_message("hello lab")
    assert receipt["received_chars"] == 9

    # Stored encrypted: the canary is not in the blob on disk
    blob = next(lab.settings.storage_dir.glob("*.enc"))
    assert b"S1-CANARY" not in blob.read_bytes()

    assert any(e["username"] == "alice" for e in lab.events("AUTH_SUCCESS"))
    granted = {(e["op"], e["details"].get("permission")) for e in lab.events("ACCESS_GRANTED")
               if e.get("username") == "alice"}
    assert {("UPLOAD_BEGIN", "UPLOAD_RESOURCE"), ("READ_RESOURCE", "READ_RESOURCE")} <= granted
    msg_grant = [e for e in lab.events("ACCESS_GRANTED") if e["op"] == "SEND_MESSAGE"][-1]
    assert msg_grant["details"] == {"reason": "session_only", "chars": 9}   # length only, never the text
    done = lab.events("UPLOAD_COMPLETED")
    assert done and done[-1]["resource"] == "s1.bin" and done[-1]["details"]["size"] == len(data)


# ===========================================================================
# S2 - denied RBAC
# ===========================================================================
@async_test
async def test_s2_rbac_denied(lab, tmp_path):
    alice = await lab.login("alice")
    await alice.upload(write_file(tmp_path, "keep.txt", b"important"))

    for coro, perm in [(alice.delete("keep.txt"), "DELETE_RESOURCE"),
                       (alice.audit_logs(), "VIEW_AUDIT_LOGS"),
                       (alice.manage_users("list"), "MANAGE_USERS")]:
        with pytest.raises(ServerError) as exc:
            await coro
        assert exc.value.code == "forbidden"

    assert lab.resource_names() == ["keep.txt"]          # the denied delete changed nothing
    assert (await alice.whoami())["role"] == "Researcher"  # session is still fine

    bob = await lab.login("bob")
    with pytest.raises(ServerError, match="forbidden"):
        await bob.manage_users("list")

    denied = [(e["username"], e["op"], e["details"]["reason"]) for e in lab.events("ACCESS_DENIED")]
    assert ("alice", "DELETE_RESOURCE", "role_lacks_permission") in denied
    assert ("alice", "VIEW_AUDIT_LOGS", "role_lacks_permission") in denied
    assert ("alice", "MANAGE_USERS", "role_lacks_permission") in denied
    assert ("bob", "MANAGE_USERS", "role_lacks_permission") in denied


EXPECTED = {
    Role.RESEARCHER:  {"READ_RESOURCE", "UPLOAD_RESOURCE"},
    Role.LAB_MANAGER: {"READ_RESOURCE", "UPLOAD_RESOURCE", "DELETE_RESOURCE", "VIEW_AUDIT_LOGS"},
    Role.ADMIN:       {"READ_RESOURCE", "UPLOAD_RESOURCE", "DELETE_RESOURCE", "VIEW_AUDIT_LOGS", "MANAGE_USERS"},
}
PERM_TO_OP = {"READ_RESOURCE": Op.READ_RESOURCE, "UPLOAD_RESOURCE": Op.UPLOAD_BEGIN,
              "DELETE_RESOURCE": Op.DELETE_RESOURCE, "VIEW_AUDIT_LOGS": Op.VIEW_AUDIT_LOGS,
              "MANAGE_USERS": Op.MANAGE_USERS}


@pytest.mark.parametrize("role", list(Role))
@pytest.mark.parametrize("perm", list(PERM_TO_OP))
def test_rbac_matrix(role, perm):
    """The full 3 roles x 5 operations table."""
    assert bool(rbac.authorize(role, PERM_TO_OP[perm])) == (perm in EXPECTED[role])


def test_rbac_default_deny():
    assert not rbac.authorize("Root", Op.READ_RESOURCE)          # unknown role
    assert not rbac.authorize(Role.ADMIN, "FORMAT_DISK")         # unknown op
    assert not rbac.authorize(Role.ADMIN, Op.RESPONSE)           # real op, but not mapped
    assert set(rbac.OP_REQUIREMENTS) <= set(Op)


# ===========================================================================
# S3 - wrong password (generic error, lockout)
# ===========================================================================
@async_test
async def test_s3_wrong_password_generic_and_lockout(lab):
    replies = []
    for user, pw in [("alice", "wrong-password-1"), ("ghost-user", "whatever-pass-1")]:
        with pytest.raises(ServerError) as exc:
            await lab.new_client().login(user, pw)
        replies.append((exc.value.code, exc.value.message))
    # Wrong password and unknown user look identical to the client
    assert replies == [("auth_failed", GENERIC)] * 2

    # 5 failures for alice in total -> 60 s lockout
    c = lab.new_client()
    for _ in range(4):
        with pytest.raises(ServerError):
            await c.login("alice", "wrong-password-x")
    with pytest.raises(ServerError) as exc:        # correct password, but locked
        await lab.new_client().login("alice", PASSWORDS["alice"])
    assert (exc.value.code, exc.value.message) == ("auth_failed", GENERIC)

    lab.clock.offset += 61
    assert (await lab.login("alice")).info.username == "alice"

    fails = lab.events("AUTH_FAILURE")
    lockouts = lab.events("AUTH_LOCKOUT")
    assert len(fails) >= 5 and lockouts
    assert lockouts[0]["details"]["lockout_seconds"] == 60
    assert all("username" not in e and len(e["subject_ref"]) == 16 for e in fails + lockouts)
    text = lab.settings.audit_log_path.read_text()
    assert "wrong-password" not in text and "ghost-user" not in text and PASSWORDS["alice"] not in text


# ===========================================================================
# S4 - tampered ciphertext / header
# ===========================================================================
@async_test
async def test_s4_tampered_ciphertext_rejected_before_execution(lab, tmp_path):
    alice = await lab.login("alice")
    await alice.upload(write_file(tmp_path, "target.dat", b"must survive"))
    bob = await lab.login("bob")

    # A real DELETE with one ciphertext bit flipped
    frame = bob.seal_frame("DELETE_RESOURCE", encode_json({"name": "target.dat"}))
    body = await send_and_read_error(bob, flip(frame, len(frame) - 20))
    assert body["error"] == "integrity_failure"
    assert lab.resource_names() == ["target.dat"]      # the handler never ran

    # The op name is in the AAD: renaming the op makes the tag fail too
    frame = bob.seal_frame("DELETE_RESOURCE", encode_json({"name": "target.dat"}))
    op_pos = ce.HEADER_FIXED_BYTES
    tampered = bytearray(frame)
    tampered[op_pos] = ord("E")                          # DELETE_... -> EELETE_... (still valid syntax)
    body = await send_and_read_error(bob, bytes(tampered))
    assert body["error"] == "integrity_failure"
    assert lab.resource_names() == ["target.dat"]

    # Session still usable (gaps in seq are allowed), and a genuine delete works
    assert (await bob.delete("target.dat"))["deleted"] == "target.dat"

    events = lab.events("INTEGRITY_FAILURE")
    assert len(events) == 2 and all(e["username"] == "bob" and "rejected_seq" in e["details"] for e in events)
    assert "session_ref" in events[0] and "session_id" not in events[0]


@async_test
async def test_security_failures_revoke_session_after_three(lab):
    bob = await lab.login("bob")
    for i in range(3):
        frame = flip(bob.seal_frame("PING"), -1)
        await bob.send_frame(frame)
        msg = await bob.recv_message()
        assert decode_json(msg.payload)["error"] == "integrity_failure"
    with pytest.raises(ClientError, match="closed"):
        await bob.ping()
    assert lab.events("SESSION_REVOKED")[-1]["details"]["reason"] == "too_many_security_failures"


# ===========================================================================
# S5 - replay attack
# ===========================================================================
@async_test
async def test_s5_replay_rejected(lab, tmp_path):
    alice = await lab.login("alice")
    bob = await lab.login("bob")
    src = write_file(tmp_path, "r1.dat", b"version 1")
    await alice.upload(src)

    # Capture a genuine DELETE
    delete_frame = bob.seal_frame("DELETE_RESOURCE", encode_json({"name": "r1.dat"}))
    await bob.send_frame(delete_frame)
    msg = await bob.recv_message()
    assert decode_json(msg.payload)["data"]["deleted"] == "r1.dat"

    # The resource comes back, then the captured DELETE is replayed
    await alice.upload(src)
    body = await send_and_read_error(bob, delete_frame)
    assert body["error"] == "replay_detected"
    assert lab.resource_names() == ["r1.dat"]            # the replay did nothing
    assert (await bob.ping()) > 0                         # session continues

    # Replaying on a NEW connection doesn't work either: no session exists there
    eve = lab.new_client()
    await eve.connect()
    await eve.send_frame(delete_frame)
    ftype, raw = await eve._read(65536)
    assert ftype == FRAME_PLAIN and decode_json(raw)["error"] == "login_required"
    assert lab.resource_names() == ["r1.dat"]

    rep = lab.events("REPLAY_DETECTED")
    assert len(rep) == 1 and rep[0]["username"] == "bob"
    assert rep[0]["details"]["rejected_seq"] == ce.parse_frame(delete_frame).seq


# ===========================================================================
# S6 - expired session
# ===========================================================================
@async_test
async def test_s6_expired_session(lab):
    alice = await lab.login("alice")
    assert (await alice.ping()) > 0

    lab.clock.offset += lab.settings.session_ttl_seconds + 1
    with pytest.raises(ServerError) as exc:
        await alice.list_resources()
    assert exc.value.code == "session_expired"
    assert not alice.logged_in                               # client dropped its keys

    rows = lab.storage.db.query("SELECT revoke_reason FROM sessions WHERE revoked_at IS NOT NULL")
    assert [r[0] for r in rows] == ["expired"]
    ev = lab.events("SESSION_EXPIRED")
    assert len(ev) == 1 and ev[0]["username"] == "alice" and ev[0]["op"] == "LIST_RESOURCES"

    assert (await lab.login("alice")).logged_in               # a fresh login works


# ===========================================================================
# S7 - corrupted file in transit
# ===========================================================================
async def upload_with_tampered_chunk(client: LabClient, name: str, data: bytes, bad_chunk: int) -> dict:
    await client.request(Op.UPLOAD_BEGIN, {"name": name, "size": len(data)})
    for i, off in enumerate(range(0, len(data), CHUNK)):
        frame = client.seal_frame("UPLOAD_CHUNK", data[off:off + CHUNK])
        if i == bad_chunk:
            frame = flip(frame, len(frame) - 100)        # a bit flip inside the file bytes
        await client.send_frame(frame)
        msg = await client.recv_message()
        body = decode_json(msg.payload)
        if msg.op == Op.ERROR.value:
            return body
    raise AssertionError("tampered chunk was accepted")


@async_test
async def test_s7_corrupted_upload_in_transit(lab):
    alice = await lab.login("alice")
    data = os.urandom(5 * CHUNK)
    body = await upload_with_tampered_chunk(alice, "experiment.raw", data, bad_chunk=2)
    assert body["error"] == "integrity_failure"

    # The upload was aborted on the spot: nothing to commit, nothing on disk
    with pytest.raises(ServerError, match="No upload in progress"):
        await alice.request(Op.UPLOAD_COMMIT, {"sha256": "0" * 64})
    assert lab.resource_names() == []
    assert list(lab.settings.storage_dir.iterdir()) == []

    fi = lab.events("FILE_INTEGRITY_FAILURE")
    assert fi and fi[-1]["resource"] == "experiment.raw" and fi[-1]["details"]["reason"] == "upload_aborted_in_transit"
    assert lab.events("INTEGRITY_FAILURE")


@async_test
async def test_s7_corrupted_download_in_transit(lab, tmp_path, monkeypatch):
    alice = await lab.login("alice")
    data = os.urandom(3 * CHUNK)
    await alice.upload(write_file(tmp_path, "d.bin", data))

    # Corrupt the server's outgoing DOWNLOAD_CHUNK frames after encryption,
    # as a broken link or a hostile middlebox inside the TLS tunnel would
    async def corrupting_send(self, op, payload):
        frame = self.channel.seal(op.value, payload)
        if op is Op.DOWNLOAD_CHUNK:
            frame = flip(frame, len(frame) - 50)
        await write_frame(self.writer, FRAME_SECURE, frame)
    monkeypatch.setattr(srvmod.Connection, "_send_secure", corrupting_send)

    with pytest.raises(SecurityError, match="INTEGRITY_FAILURE"):
        await alice.download("d.bin", tmp_path / "out.bin")
    assert not (tmp_path / "out.bin").exists()                  # nothing saved
    assert not list(tmp_path.glob(".*.part"))                   # no partial file left behind
    assert not alice.connected                                  # client refuses to continue


@async_test
async def test_s7_upload_hash_mismatch_and_at_rest_corruption(lab, tmp_path):
    alice = await lab.login("alice")
    # Declared SHA-256 doesn't match the bytes received
    await alice.request(Op.UPLOAD_BEGIN, {"name": "h.bin", "size": 4})
    await alice.request(Op.UPLOAD_CHUNK, raw=b"abcd")
    with pytest.raises(ServerError) as exc:
        await alice.request(Op.UPLOAD_COMMIT, {"sha256": "f" * 64})
    assert exc.value.code == "upload_failed"
    assert lab.resource_names() == []

    # A blob corrupted at rest is caught on download
    await alice.upload(write_file(tmp_path, "rest.bin", os.urandom(2 * CHUNK)))
    blob = next(lab.settings.storage_dir.glob("*.enc"))
    blob.write_bytes(flip(blob.read_bytes(), 500))
    with pytest.raises(ServerError) as exc:
        await alice.download("rest.bin", tmp_path / "rest-out.bin")
    assert exc.value.code == "file_corrupted" and not (tmp_path / "rest-out.bin").exists()
    reasons = {e["details"]["reason"] for e in lab.events("FILE_INTEGRITY_FAILURE")}
    assert {"size_or_sha256_mismatch", "stored_file_failed_verification"} <= reasons


# ===========================================================================
# S8 - disabled account with an active session
# ===========================================================================
@async_test
async def test_s8_disabled_account_with_active_session(lab):
    alice = await lab.login("alice")
    admin = await lab.login("admin")
    assert (await alice.ping()) > 0

    result = await admin.manage_users("disable", username="alice")
    assert result["revoked_sessions"] == 1

    with pytest.raises(ServerError) as exc:
        await alice.list_resources()          # very next request, same live connection
    assert exc.value.code == "session_invalid"
    assert not alice.logged_in

    with pytest.raises(ServerError) as exc:   # can't log back in; reply is still generic
        await lab.new_client().login("alice", PASSWORDS["alice"])
    assert exc.value.message == GENERIC

    dis = lab.events("USER_DISABLED")
    assert dis[-1]["username"] == "admin" and dis[-1]["details"]["target_username"] == "alice"
    inv = lab.events("SESSION_INVALID")
    assert inv[-1]["username"] == "alice" and inv[-1]["details"]["reason"] == "account_disabled"
    assert lab.events("AUTH_FAILURE")[-1]["details"]["reason"] == "account_disabled"

    await admin.manage_users("enable", username="alice")
    assert (await lab.login("alice")).logged_in


# ===========================================================================
# Supporting checks: transport, protocol, audit privacy
# ===========================================================================
@async_test
async def test_tls12_client_rejected(lab):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(lab.certs / "ca.crt")
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    with pytest.raises((ssl.SSLError, ConnectionError)):
        await asyncio.open_connection("127.0.0.1", lab.port, ssl=ctx, server_hostname="localhost")


@async_test
async def test_wrong_hostname_rejected_by_client(lab):
    c = LabClient(lab.config(server_name="not-the-lab.example"))
    with pytest.raises(SecurityError):
        await c.connect()


@async_test
async def test_plaintext_after_login_closes_connection(lab):
    bob = await lab.login("bob")
    await bob.send_frame(encode_json({"op": "LOGIN"}), FRAME_PLAIN)
    with pytest.raises(ClientError, match="closed"):
        await bob.recv_message()
    assert lab.events("PROTOCOL_ERROR")[-1]["details"]["reason"] == "plaintext_after_login"


@async_test
async def test_audit_log_privacy_and_tamper_evidence(lab, tmp_path):
    alice = await lab.login("alice")
    session_id = alice._ch.session_id
    await alice.send_message("MESSAGE-CANARY-7731")
    await alice.upload(write_file(tmp_path, "c.bin", b"FILE-CANARY-4410" * 100))
    with pytest.raises(ServerError):
        await lab.new_client().login("Hunter2-typed-as-username", "x")
    admin = await lab.login("admin")
    await admin.manage_users("enroll", username="carol", password="Silver-Comet-55!", role="Researcher")

    text = lab.settings.audit_log_path.read_text()
    for needle in [*PASSWORDS.values(), "Silver-Comet-55!", "MESSAGE-CANARY", "FILE-CANARY",
                   "Hunter2-typed-as-username", session_id.hex(), base64.b64encode(session_id).decode(),
                   '"session_id"', '"session_key"', '"password"']:
        assert needle not in text, f"{needle!r} leaked into the audit log"

    # The logger drops non-allowlisted or secret-looking fields even if a caller passes them
    rec = lab.audit.log("ACCESS_GRANTED", outcome="success", password="oops", session_key="k", payload="p",
                        reason="ok")
    assert rec["details"] == {"reason": "ok"} and rec["dropped_fields"] == 3

    assert lab.audit.verify().ok
    # Edit one historical line: the chain breaks exactly there
    path = lab.settings.audit_log_path
    lines = path.read_text().splitlines()
    lines[2] = lines[2].replace('"outcome":"success"', '"outcome":"failure"', 1)
    path.write_text("\n".join(lines) + "\n")
    result = lab.audit.verify()
    assert not result.ok and result.problem.startswith("line 3")


@async_test
async def test_logout_revokes_session_and_is_logged(lab):
    """A-FR-06 / A-SR-08: logout is audited and the session dies server-side at once."""
    alice = await lab.login("alice")
    frame = alice.seal_frame("PING")             # captured before logout, never sent
    await alice.logout()
    assert not alice.logged_in

    rows = lab.storage.db.query("SELECT revoke_reason FROM sessions WHERE revoked_at IS NOT NULL")
    assert [r[0] for r in rows] == ["revoked"]
    ev = lab.events("LOGOUT")
    assert len(ev) == 1 and ev[0]["username"] == "alice" and ev[0]["outcome"] == "success"

    # The old session can't be reused on a new connection
    eve = lab.new_client()
    await eve.connect()
    await eve.send_frame(frame)
    ftype, raw = await eve._read(65536)
    assert ftype == FRAME_PLAIN and decode_json(raw)["error"] == "login_required"


@async_test
async def test_admin_reviews_audit_log_without_plaintext(lab, tmp_path):
    """A-FR-07: a reviewer sees every decision through VIEW_AUDIT_LOGS, but no protected content."""
    alice = await lab.login("alice")
    await alice.send_message("REVIEW-CANARY-MESSAGE")
    await alice.upload(write_file(tmp_path, "r.bin", b"REVIEW-CANARY-FILE" * 50))
    with pytest.raises(ServerError):
        await alice.delete("r.bin")

    admin = await lab.login("admin")
    report = await admin.audit_logs(limit=200)
    assert report["chain_ok"] is True and report["chain_problem"] is None
    events = {e["event"] for e in report["events"]}
    assert {"AUTH_SUCCESS", "ACCESS_GRANTED", "ACCESS_DENIED", "UPLOAD_COMPLETED"} <= events
    dumped = json.dumps(report)
    assert "REVIEW-CANARY" not in dumped and PASSWORDS["alice"] not in dumped
    assert all("mac" not in e and "prev" not in e for e in report["events"])

    denied = await admin.audit_logs(limit=50, event="ACCESS_DENIED")
    assert [e["op"] for e in denied["events"]] == ["DELETE_RESOURCE"]


def test_passwords_stored_as_argon2id(lab):
    """A-SR-03: only library-salted Argon2id hashes are stored; equal passwords hash differently."""
    lab.storage.users.enroll_user("carol", PASSWORDS["alice"], Role.RESEARCHER)   # same password as alice
    rows = dict(lab.storage.db.query("SELECT username, password_hash FROM users"))
    assert all(h.startswith("$argon2id$") for h in rows.values())
    assert rows["alice"] != rows["carol"]                       # per-hash random salt
    assert PASSWORDS["alice"] not in "".join(rows.values())


def test_nonce_layout_and_direction_separation():
    sid, key = ce.generate_session_credentials()
    c = ce.SecureChannel(sid, key, is_server=False)
    s = ce.SecureChannel(sid, key, is_server=True)
    frames = [c.seal("PING") for _ in range(1000)]
    nonces = [ce.parse_frame(f).nonce for f in frames]
    assert len(set(nonces)) == 1000                                  # never reused
    assert nonces[0] == b"\x00\x00\x00\x01" + (1).to_bytes(8, "big")  # 4-byte direction || 8-byte seq
    assert ce.parse_frame(s.seal("RESPONSE")).nonce[:4] == b"\x00\x00\x00\x02"
    with pytest.raises(ce.WrongDirectionError):                      # reflection back at the sender
        c.open(frames[0])
