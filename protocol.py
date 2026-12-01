"""Wire protocol shared by server.py and client.py.

Framing (on top of the TLS 1.3 stream):

    u32 length (big-endian) | u8 frame_type | body       length = 1 + len(body)

Frame types:
    'P' (0x50)  plain JSON. Allowed ONLY before login (LOGIN, ENROLL and their
                replies). TLS still protects it.
    'S' (0x53)  secure envelope from crypto_engine (AES-256-GCM, header as AAD).
                Required for everything after login.

The length is checked against the limit BEFORE the body is read, so an
oversized frame never gets buffered.

Payloads inside secure envelopes are compact UTF-8 JSON objects, except for
UPLOAD_CHUNK and DOWNLOAD_CHUNK, which carry raw file bytes.
"""
from __future__ import annotations

import asyncio
import json
import struct
from enum import Enum
from typing import Any

FRAME_PLAIN = 0x50
FRAME_SECURE = 0x53
_LEN = struct.Struct(">I")


class Op(str, Enum):
    # Before login, plain frames
    LOGIN = "LOGIN"
    ENROLL = "ENROLL"
    # Session-level (any authenticated, active session)
    PING = "PING"
    WHOAMI = "WHOAMI"
    LOGOUT = "LOGOUT"
    SEND_MESSAGE = "SEND_MESSAGE"
    # Protected by RBAC
    LIST_RESOURCES = "LIST_RESOURCES"
    READ_RESOURCE = "READ_RESOURCE"
    UPLOAD_BEGIN = "UPLOAD_BEGIN"
    UPLOAD_CHUNK = "UPLOAD_CHUNK"
    UPLOAD_COMMIT = "UPLOAD_COMMIT"
    UPLOAD_ABORT = "UPLOAD_ABORT"
    DELETE_RESOURCE = "DELETE_RESOURCE"
    VIEW_AUDIT_LOGS = "VIEW_AUDIT_LOGS"
    MANAGE_USERS = "MANAGE_USERS"
    # Server -> client
    RESPONSE = "RESPONSE"
    ERROR = "ERROR"
    DOWNLOAD_CHUNK = "DOWNLOAD_CHUNK"
    DOWNLOAD_END = "DOWNLOAD_END"


CLIENT_SECURE_OPS = frozenset({
    Op.PING, Op.WHOAMI, Op.LOGOUT, Op.SEND_MESSAGE, Op.LIST_RESOURCES, Op.READ_RESOURCE,
    Op.UPLOAD_BEGIN, Op.UPLOAD_CHUNK, Op.UPLOAD_COMMIT, Op.UPLOAD_ABORT, Op.DELETE_RESOURCE,
    Op.VIEW_AUDIT_LOGS, Op.MANAGE_USERS,
})
RAW_PAYLOAD_OPS = frozenset({Op.UPLOAD_CHUNK, Op.DOWNLOAD_CHUNK})


class ProtocolError(Exception):
    """The peer broke the framing rules. The connection can't continue."""


class FrameTooLargeError(ProtocolError):
    pass


async def read_frame(reader: asyncio.StreamReader, max_body: int) -> tuple[int, bytes]:
    """Read one frame. Raises asyncio.IncompleteReadError on a clean EOF."""
    raw = await reader.readexactly(_LEN.size)
    (length,) = _LEN.unpack(raw)
    if length < 1:
        raise ProtocolError("empty frame")
    if length - 1 > max_body:
        raise FrameTooLargeError(f"frame of {length} bytes exceeds limit")
    data = await reader.readexactly(length)
    ftype = data[0]
    if ftype not in (FRAME_PLAIN, FRAME_SECURE):
        raise ProtocolError("unknown frame type")
    return ftype, data[1:]


async def write_frame(writer: asyncio.StreamWriter, ftype: int, body: bytes) -> None:
    writer.write(_LEN.pack(len(body) + 1) + bytes([ftype]) + body)
    await writer.drain()


def encode_json(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def decode_json(payload: bytes) -> dict[str, Any]:
    """Parse a JSON object. Anything else (array, number, bad UTF-8) is a ValueError."""
    try:
        obj = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("payload is not valid UTF-8 JSON") from None
    if not isinstance(obj, dict):
        raise ValueError("payload must be a JSON object")
    return obj
