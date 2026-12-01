"""Application-layer authenticated encryption for Secure Lab Access.

This layer runs *inside* TLS 1.3. TLS protects the connection; this layer
binds every message to a session, an order, a time and an operation, so a
message cannot be replayed, reordered, reflected or moved to another session
even by something that sits behind TLS termination.

Wire format of one envelope (all integers big-endian)
------------------------------------------------------
    offset  size  field
    0       1     version          (= 1)
    1       4     direction        (1 = client->server, 2 = server->client)
    5       8     seq              (monotonic, starts at 1, per direction)
    13      8     timestamp_ms     (sender's Unix time in milliseconds)
    21      32    session_id
    53      1     op_len
    54      n     op               (ASCII, e.g. b"UPLOAD_CHUNK")
    54+n    ...   AES-256-GCM ciphertext || 16-byte tag

    nonce = direction (4 bytes) || seq (8 bytes)     -> 96 bits, never repeats
    AAD   = domain label || the entire header above  -> every header byte is authenticated

Receive order (enforced by SecureChannel.open):
    1. Structural header parse only (lengths, version, op format). Payload untouched.
    2. Direction and session_id must match this channel.
    3. AES-GCM tag verified. Plaintext exists only after this succeeds.
    4. seq must be strictly greater than the last accepted seq (else replay).
    5. timestamp must be within the allowed clock skew.
    6. Only then is the seq committed and the plaintext returned to the caller.

Keys: the 256-bit session_key from login is never used directly. HKDF-SHA256
derives one key per direction, so a message reflected back at its sender fails
the tag check. (The explicit direction check in step 2 also catches it.)

The module also provides chunked encryption for files at rest (FileEncryptor /
decrypt_file_stream). It uses a fresh HKDF-derived key per file, and protects
the chunk order and the end of the file against truncation.

STATUS (requirement A-SR-02): key establishment and transport security rely
on standard TLS 1.3. The envelope format in this module is a custom TEACHING
layer added on top of TLS to demonstrate AAD binding, nonce discipline and
replay rejection. It is experimental, has had no independent review, and is
NOT production-ready. Built only from standard primitives (AES-256-GCM and
HKDF-SHA256 from the `cryptography` library); no home-made ciphers.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import struct
import sys
import threading
import time
from dataclasses import dataclass
from enum import IntEnum
from typing import BinaryIO, Callable, Iterator

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

if sys.version_info < (3, 11):   # project baseline (requirements doc 1.3)
    raise SystemExit(f"Secure Lab Access needs Python 3.11 or newer; this is {sys.version.split()[0]}")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
PROTOCOL_VERSION = 1
KEY_BYTES = 32            # AES-256
SESSION_ID_BYTES = 32     # 256-bit session identifier
NONCE_BYTES = 12          # 96-bit GCM nonce
TAG_BYTES = 16            # 128-bit GCM tag
MAX_SEQ = 2**64 - 1
MAX_OP_BYTES = 32
MAX_PAYLOAD_BYTES = 64 * 1024 * 1024   # hard ceiling; the frame limit in config is lower

_HEADER = struct.Struct(">BIQQ32sB")    # version, direction, seq, ts_ms, session_id, op_len
HEADER_FIXED_BYTES = _HEADER.size       # 54
MIN_FRAME_BYTES = HEADER_FIXED_BYTES + 1 + TAG_BYTES
ENVELOPE_OVERHEAD = HEADER_FIXED_BYTES + MAX_OP_BYTES + TAG_BYTES

_OP_RE = re.compile(rb"^[A-Z][A-Z0-9_]{0,31}$")
_MSG_AAD_LABEL = b"SecureLabAccess/v1/msg\x00"
_KDF_C2S = b"SecureLabAccess/v1/key/c2s"
_KDF_S2C = b"SecureLabAccess/v1/key/s2c"


class Direction(IntEnum):
    CLIENT_TO_SERVER = 0x00000001
    SERVER_TO_CLIENT = 0x00000002


# ---------------------------------------------------------------------------
# Errors. Each carries an audit event code and only non-secret context.
# ---------------------------------------------------------------------------
class CryptoError(Exception):
    audit_event = "CRYPTO_ERROR"

    def __init__(self, message: str, *, seq: int | None = None) -> None:
        super().__init__(message)
        self.seq = seq


class MalformedMessageError(CryptoError):
    audit_event = "MALFORMED_MESSAGE"


class WrongDirectionError(CryptoError):
    """A message carrying our own send direction: reflection, or a client/server mix-up."""
    audit_event = "INTEGRITY_FAILURE"


class SessionMismatchError(CryptoError):
    audit_event = "SESSION_MISMATCH"


class IntegrityError(CryptoError):
    """The GCM tag did not verify: ciphertext, header or tag was altered, or the key is wrong."""
    audit_event = "INTEGRITY_FAILURE"


class ReplayError(CryptoError):
    audit_event = "REPLAY_DETECTED"


class StaleMessageError(CryptoError):
    audit_event = "STALE_TIMESTAMP"


class SequenceExhaustedError(CryptoError):
    audit_event = "SEQUENCE_EXHAUSTED"


class FileIntegrityError(IntegrityError):
    audit_event = "FILE_INTEGRITY_FAILURE"


# ---------------------------------------------------------------------------
# Key helpers
# ---------------------------------------------------------------------------
def generate_session_credentials() -> tuple[bytes, bytes]:
    """Return (session_id, session_key), 256 bits each, from the OS CSPRNG."""
    return secrets.token_bytes(SESSION_ID_BYTES), secrets.token_bytes(KEY_BYTES)


def hkdf_derive(key: bytes, *, info: bytes, salt: bytes | None = None, length: int = KEY_BYTES) -> bytes:
    """HKDF-SHA256 (RFC 5869). Distinct `info` labels give independent subkeys."""
    if len(key) < 16:
        raise ValueError("input key too short")
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(key)


def keyed_fingerprint(key: bytes, data: bytes | str, *, label: str, hex_chars: int = 32) -> str:
    """HMAC-SHA256(key, label || 0x00 || data), hex, truncated.

    Gives stable pseudonyms (for audit logs and throttle keys) that cannot be
    reversed or brute-forced without the key. Each use has its own `label` so
    pseudonyms from different contexts can't be linked to each other.
    """
    if isinstance(data, str):
        data = data.encode("utf-8")
    mac = hmac.new(key, label.encode("ascii") + b"\x00" + data, hashlib.sha256).hexdigest()
    return mac[:hex_chars]


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


# ---------------------------------------------------------------------------
# Envelope parsing (structure only, nothing trusted until the tag verifies)
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class Envelope:
    version: int
    direction: int
    seq: int
    timestamp_ms: int
    session_id: bytes
    op: str
    header: bytes        # exact bytes used as AAD
    ciphertext: bytes    # ciphertext || tag

    @property
    def nonce(self) -> bytes:
        return build_nonce(self.direction, self.seq)


def build_nonce(direction: int, seq: int) -> bytes:
    """96-bit nonce: 4-byte direction || 8-byte sequence number."""
    return struct.pack(">IQ", direction, seq)


def _encode_op(op: str) -> bytes:
    raw = op.encode("ascii") if isinstance(op, str) else b""
    if not _OP_RE.fullmatch(raw):
        raise ValueError("operation must match [A-Z][A-Z0-9_]{0,31}")
    return raw


def parse_frame(frame: bytes | bytearray | memoryview) -> Envelope:
    """Split a frame into header fields and ciphertext. Checks structure only:
    nothing here proves the frame is authentic."""
    frame = bytes(frame)
    if len(frame) < MIN_FRAME_BYTES:
        raise MalformedMessageError("frame too short")
    version, direction, seq, ts_ms, session_id, op_len = _HEADER.unpack_from(frame, 0)
    if version != PROTOCOL_VERSION:
        raise MalformedMessageError("unsupported protocol version")
    if direction not in (Direction.CLIENT_TO_SERVER, Direction.SERVER_TO_CLIENT):
        raise MalformedMessageError("invalid direction")
    if not 1 <= op_len <= MAX_OP_BYTES:
        raise MalformedMessageError("invalid operation length")
    header_end = HEADER_FIXED_BYTES + op_len
    if len(frame) < header_end + TAG_BYTES:
        raise MalformedMessageError("frame truncated")
    op_raw = frame[HEADER_FIXED_BYTES:header_end]
    if not _OP_RE.fullmatch(op_raw):
        raise MalformedMessageError("invalid operation format")
    if seq == 0:
        raise MalformedMessageError("sequence numbers start at 1")
    return Envelope(
        version=version, direction=direction, seq=seq, timestamp_ms=ts_ms,
        session_id=session_id, op=op_raw.decode("ascii"),
        header=frame[:header_end], ciphertext=frame[header_end:],
    )


def peek_session_id(frame: bytes | bytearray | memoryview) -> bytes:
    """Read the claimed session_id so the server can find the right channel.
    The claim is untrusted until SecureChannel.open() verifies the tag."""
    return parse_frame(frame).session_id


@dataclass(frozen=True, slots=True)
class OpenedMessage:
    op: str
    payload: bytes
    seq: int
    timestamp_ms: int


# ---------------------------------------------------------------------------
# SecureChannel: one per session, held in memory only
# ---------------------------------------------------------------------------
class SecureChannel:
    """Seals outgoing and opens incoming envelopes for one session.

    Thread-safe: the send counter and the receive replay check each have a
    lock, so the same frame opened twice at once is accepted only once.
    """

    def __init__(
        self,
        session_id: bytes,
        session_key: bytes,
        *,
        is_server: bool,
        max_clock_skew_ms: int = 30_000,
        clock_ms: Callable[[], int] | None = None,
    ) -> None:
        if len(session_id) != SESSION_ID_BYTES:
            raise ValueError("session_id must be 32 bytes")
        if len(session_key) != KEY_BYTES:
            raise ValueError("session_key must be 32 bytes")

        # One key per direction. session_id acts as the HKDF salt.
        k_c2s = hkdf_derive(session_key, salt=session_id, info=_KDF_C2S)
        k_s2c = hkdf_derive(session_key, salt=session_id, info=_KDF_S2C)
        if is_server:
            self._send_dir, self._recv_dir = Direction.SERVER_TO_CLIENT, Direction.CLIENT_TO_SERVER
            send_key, recv_key = k_s2c, k_c2s
        else:
            self._send_dir, self._recv_dir = Direction.CLIENT_TO_SERVER, Direction.SERVER_TO_CLIENT
            send_key, recv_key = k_c2s, k_s2c

        self._session_id = bytes(session_id)
        self._send_aead = AESGCM(send_key)
        self._recv_aead = AESGCM(recv_key)
        self._send_seq = 0          # last seq sent
        self._recv_seq = 0          # last seq accepted
        self._send_lock = threading.Lock()
        self._recv_lock = threading.Lock()
        self._skew_ms = max_clock_skew_ms
        self._clock_ms = clock_ms or _now_ms

    # -- read-only state -------------------------------------------------
    @property
    def session_id(self) -> bytes:
        return self._session_id

    @property
    def last_sent_seq(self) -> int:
        return self._send_seq

    @property
    def last_received_seq(self) -> int:
        return self._recv_seq

    # -- sending ---------------------------------------------------------
    def seal(self, op: str, payload: bytes = b"") -> bytes:
        """Encrypt `payload` and return a complete envelope (header || ciphertext || tag)."""
        op_raw = _encode_op(op)
        if len(payload) > MAX_PAYLOAD_BYTES:
            raise ValueError("payload too large")
        with self._send_lock:
            if self._send_seq >= MAX_SEQ:
                # Never wrap around: wrapping would reuse a nonce under the same key
                raise SequenceExhaustedError("send sequence exhausted; start a new session")
            self._send_seq += 1
            seq = self._send_seq
        header = _HEADER.pack(
            PROTOCOL_VERSION, self._send_dir, seq, self._clock_ms(),
            self._session_id, len(op_raw),
        ) + op_raw
        ct = self._send_aead.encrypt(build_nonce(self._send_dir, seq), bytes(payload), _MSG_AAD_LABEL + header)
        return header + ct

    # -- receiving -------------------------------------------------------
    def open(self, frame: bytes | bytearray | memoryview) -> OpenedMessage:
        """Verify and decrypt one envelope. Raises a CryptoError subclass on any
        failure. The caller gets no plaintext unless every check passes."""
        env = parse_frame(frame)

        if env.direction != self._recv_dir:
            raise WrongDirectionError("unexpected message direction", seq=env.seq)
        if not hmac.compare_digest(env.session_id, self._session_id):
            raise SessionMismatchError("session_id does not match this channel", seq=env.seq)

        # Tag check first: AESGCM.decrypt returns plaintext only after the tag verifies
        try:
            plaintext = self._recv_aead.decrypt(env.nonce, env.ciphertext, _MSG_AAD_LABEL + env.header)
        except InvalidTag:
            raise IntegrityError("authentication tag verification failed", seq=env.seq) from None

        with self._recv_lock:
            # The message is authentic. Now check that it is fresh.
            if env.seq <= self._recv_seq:
                raise ReplayError(
                    f"sequence {env.seq} already used (last accepted {self._recv_seq})", seq=env.seq
                )
            if abs(self._clock_ms() - env.timestamp_ms) > self._skew_ms:
                raise StaleMessageError("timestamp outside allowed clock skew", seq=env.seq)
            # Gaps are allowed: a message the receiver rejected still used up its
            # seq at the sender. Going backwards is never allowed.
            self._recv_seq = env.seq

        return OpenedMessage(op=env.op, payload=plaintext, seq=env.seq, timestamp_ms=env.timestamp_ms)


# ---------------------------------------------------------------------------
# Files at rest: chunked AES-256-GCM with a fresh key per file
# ---------------------------------------------------------------------------
#   header : magic "SLAF" | version u8 | salt 32B | resource_id 16B | chunk_size u32
#   chunks : [u32 length][ciphertext||tag] ...   (last chunk flagged final)
#
#   file_key = HKDF(master, salt, info = label || resource_id)
#   nonce    = 0x000000 || final_flag u8 || chunk_index u64
#   AAD      = label || header || chunk_index u64 || final_flag u8
#
# Moving, reordering, dropping or truncating chunks, or swapping blobs between
# resources, makes the tag check fail.
_FILE_MAGIC = b"SLAF"
_FILE_VERSION = 1
_FILE_HEADER = struct.Struct(">4sB32s16sI")
_FILE_AAD_LABEL = b"SecureLabAccess/v1/file\x00"
_FILE_KDF_LABEL = b"SecureLabAccess/v1/file-key/"
_CHUNK_LEN = struct.Struct(">I")
_CHUNK_TRAILER = struct.Struct(">QB")
MAX_FILE_CHUNK_BYTES = 16 * 1024 * 1024


def _file_nonce(index: int, final: bool) -> bytes:
    return b"\x00\x00\x00" + (b"\x01" if final else b"\x00") + struct.pack(">Q", index)


class FileEncryptor:
    """Streaming encryptor. Call update() any number of times, then finalize() once."""

    def __init__(self, master_key: bytes, resource_id: bytes, out: BinaryIO, *, chunk_size: int = 65_536) -> None:
        if len(resource_id) != 16:
            raise ValueError("resource_id must be 16 bytes")
        if not 1 <= chunk_size <= MAX_FILE_CHUNK_BYTES:
            raise ValueError("invalid chunk size")
        salt = secrets.token_bytes(32)
        self._header = _FILE_HEADER.pack(_FILE_MAGIC, _FILE_VERSION, salt, resource_id, chunk_size)
        self._aead = AESGCM(hkdf_derive(master_key, salt=salt, info=_FILE_KDF_LABEL + resource_id))
        self._out = out
        self._chunk = chunk_size
        self._buf = bytearray()
        self._index = 0
        self._done = False
        out.write(self._header)

    def update(self, data: bytes) -> None:
        if self._done:
            raise RuntimeError("encryptor already finalized")
        self._buf += data
        # Keep at least one byte (or an empty final chunk) back for finalize()
        while len(self._buf) > self._chunk:
            self._emit(bytes(self._buf[: self._chunk]), final=False)
            del self._buf[: self._chunk]

    def finalize(self) -> None:
        if self._done:
            raise RuntimeError("encryptor already finalized")
        self._emit(bytes(self._buf), final=True)   # may be empty, e.g. a zero-byte file
        self._buf.clear()
        self._done = True

    def _emit(self, chunk: bytes, *, final: bool) -> None:
        aad = _FILE_AAD_LABEL + self._header + _CHUNK_TRAILER.pack(self._index, int(final))
        ct = self._aead.encrypt(_file_nonce(self._index, final), chunk, aad)
        self._out.write(_CHUNK_LEN.pack(len(ct)) + ct)
        self._index += 1


def _read_exact(src: BinaryIO, n: int) -> bytes:
    data = src.read(n)
    if len(data) != n:
        raise FileIntegrityError("encrypted file truncated")
    return data


def _read_record(src: BinaryIO, max_len: int) -> bytes | None:
    raw_len = src.read(_CHUNK_LEN.size)
    if raw_len == b"":
        return None
    if len(raw_len) != _CHUNK_LEN.size:
        raise FileIntegrityError("encrypted file truncated")
    (length,) = _CHUNK_LEN.unpack(raw_len)
    if not TAG_BYTES <= length <= max_len:
        raise FileIntegrityError("invalid chunk length")   # stops a corrupt length from allocating huge buffers
    return _read_exact(src, length)


def decrypt_file_stream(master_key: bytes, resource_id: bytes, src: BinaryIO) -> Iterator[bytes]:
    """Yield plaintext chunks. Each chunk is verified before it is yielded.

    If a later chunk fails, FileIntegrityError is raised at that point, so
    callers must treat the output as provisional until the generator ends
    normally (write to a temp file, rename only on success).
    """
    header = _read_exact(src, _FILE_HEADER.size)
    magic, version, salt, stored_rid, chunk_size = _FILE_HEADER.unpack(header)
    if magic != _FILE_MAGIC or version != _FILE_VERSION:
        raise FileIntegrityError("not a Secure Lab Access encrypted file")
    if not hmac.compare_digest(stored_rid, resource_id):
        raise FileIntegrityError("encrypted file belongs to a different resource")
    if not 1 <= chunk_size <= MAX_FILE_CHUNK_BYTES:
        raise FileIntegrityError("invalid chunk size in header")

    aead = AESGCM(hkdf_derive(master_key, salt=salt, info=_FILE_KDF_LABEL + resource_id))
    max_record = chunk_size + TAG_BYTES

    record = _read_record(src, max_record)
    if record is None:
        raise FileIntegrityError("encrypted file has no chunks")
    index = 0
    while True:
        nxt = _read_record(src, max_record)
        final = nxt is None   # the last record on disk must be the one flagged final
        aad = _FILE_AAD_LABEL + header + _CHUNK_TRAILER.pack(index, int(final))
        try:
            yield aead.decrypt(_file_nonce(index, final), record, aad)
        except InvalidTag:
            raise FileIntegrityError(f"chunk {index} failed authentication") from None
        if final:
            return
        record = nxt
        index += 1
