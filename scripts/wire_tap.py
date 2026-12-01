#!/usr/bin/env python3
"""Record what actually crosses the network, then prove it is unreadable (evidence for A-FR-05).

A passive TCP relay sits between the client and the server, copies every byte
to a capture file, and changes nothing. The TLS 1.3 connection still runs end
to end between client and server; the relay holds no keys. The analyzer then:

  * splits the captured streams into TLS records and counts them by type,
  * reads the ServerHello to show which TLS version was negotiated,
  * searches the raw bytes for any text you name (a password, a message,
    a line from an uploaded file) and reports whether it appears.

This works on any OS, without Wireshark. (Wireshark on port 8443 shows the
same thing if you prefer: only TLS handshake records, then Application Data.)

1. Start the server as usual (port 8443).
2. Start the relay:
       python scripts/wire_tap.py relay --listen 8444 --forward 127.0.0.1:8443 --out evidence/wire_capture.bin
3. Point the client at the relay and do some work (login, msg, upload, download):
       python client.py --port 8444 --user demo_researcher
4. Stop the relay with Ctrl+C, then analyze:
       python scripts/wire_tap.py analyze evidence/wire_capture.bin --find "<your password>" --find "hello lab" --find "absorbance_450nm" --report evidence/wire_report.txt

The capture holds ciphertext only. If it shows a password, keep the
capture out of your submission and screenshots, and investigate.
"""
from __future__ import annotations

import argparse
import asyncio
import struct
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

_REC = struct.Struct(">cHdI")      # direction (b'C' client->server / b'S' server->client), conn id, time, length
TLS_TYPES = {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "ApplicationData"}
TLS_VERSIONS = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}


# ---------------------------------------------------------------------------
# Relay
# ---------------------------------------------------------------------------
async def relay(listen_port: int, fwd_host: str, fwd_port: int, out: Path, once: bool = False) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    fh = open(out, "ab")
    counter = {"next": 1}
    done = asyncio.Event()

    async def pipe(reader, writer, direction: bytes, conn: int) -> None:
        try:
            while data := await reader.read(65536):
                fh.write(_REC.pack(direction, conn, time.time(), len(data)) + data)
                fh.flush()
                writer.write(data)
                await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    async def handle(c_reader, c_writer) -> None:
        conn = counter["next"]
        counter["next"] += 1
        try:
            s_reader, s_writer = await asyncio.open_connection(fwd_host, fwd_port)
        except OSError as exc:
            print(f"[conn {conn}] cannot reach {fwd_host}:{fwd_port}: {exc}")
            c_writer.close()
            return
        print(f"[conn {conn}] relaying")
        await asyncio.gather(pipe(c_reader, s_writer, b"C", conn), pipe(s_reader, c_writer, b"S", conn))
        print(f"[conn {conn}] closed")
        if once:
            done.set()

    server = await asyncio.start_server(handle, "127.0.0.1", listen_port)
    stop_note = "stops after the first connection closes" if once else "Ctrl+C to stop"
    print(f"Relaying 127.0.0.1:{listen_port} -> {fwd_host}:{fwd_port}, recording to {out} ({stop_note}).")
    try:
        async with server:
            await done.wait()
    finally:
        fh.close()


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------
def load_streams(path: Path) -> dict[tuple[int, str], bytearray]:
    streams: dict[tuple[int, str], bytearray] = defaultdict(bytearray)
    raw = path.read_bytes()
    i = 0
    while i + _REC.size <= len(raw):
        direction, conn, _, length = _REC.unpack_from(raw, i)
        i += _REC.size
        streams[(conn, direction.decode())] += raw[i:i + length]
        i += length
    return streams


def tls_records(stream: bytes):
    i = 0
    while i + 5 <= len(stream):
        ctype, version, length = stream[i], int.from_bytes(stream[i + 1:i + 3], "big"), \
            int.from_bytes(stream[i + 3:i + 5], "big")
        yield ctype, version, stream[i + 5:i + 5 + length]
        i += 5 + length


def negotiated_version(server_stream: bytes) -> str | None:
    """Read supported_versions (extension 43) from the ServerHello, which is still plaintext."""
    for ctype, _, body in tls_records(server_stream):
        if ctype != 22 or len(body) < 4 or body[0] != 2:      # handshake / ServerHello
            continue
        p = 4 + 2 + 32                                       # header, legacy_version, random
        p += 1 + body[p]                                     # legacy_session_id
        p += 2 + 1                                           # cipher_suite, compression
        ext_end = p + 2 + int.from_bytes(body[p:p + 2], "big")
        p += 2
        while p + 4 <= ext_end:
            etype, elen = int.from_bytes(body[p:p + 2], "big"), int.from_bytes(body[p + 2:p + 4], "big")
            if etype == 43 and elen == 2:
                return TLS_VERSIONS.get(int.from_bytes(body[p + 4:p + 6], "big"), "unknown")
            p += 4 + elen
        return "TLS 1.2 or older (no supported_versions)"
    return None


def analyze(path: Path, needles: list[str], controls: list[str] | None = None) -> tuple[str, bool]:
    streams = load_streams(path)
    all_bytes = b"".join(bytes(s) for s in streams.values())
    lines = [f"Capture: {path} ({len(all_bytes)} bytes of TCP payload, "
             f"{len({c for c, _ in streams})} connection(s))", ""]
    for conn in sorted({c for c, _ in streams}):
        cs, ss = bytes(streams.get((conn, "C"), b"")), bytes(streams.get((conn, "S"), b""))
        counts = Counter()
        for direction, s in (("client->server", cs), ("server->client", ss)):
            for ctype, _, _ in tls_records(s):
                counts[(direction, TLS_TYPES.get(ctype, f"type {ctype}"))] += 1
        lines.append(f"Connection {conn}: negotiated {negotiated_version(ss) or 'no ServerHello seen'}")
        for (direction, name), n in sorted(counts.items()):
            lines.append(f"  {direction:<15} {name:<17} {n:>6} records")
    lines.append("")
    leaked = False
    if controls:
        # Positive control: text that IS expected in clear (the server name in the
        # unencrypted TLS ClientHello). Finding it proves the search itself works.
        lines.append("Positive control (expected to be visible):")
        for c in controls:
            seen = c.encode("utf-8") in all_bytes
            lines.append(f"  {'visible' if seen else 'NOT SEEN: search may be broken':<14} {c!r}")
        lines.append("")
    if needles:
        lines.append("Plaintext search (raw bytes, UTF-8):")
        for n in needles:
            found = n.encode("utf-8") in all_bytes
            leaked |= found
            shown = n if len(n) <= 3 else n[:3] + "*" * (len(n) - 3)   # don't echo full secrets into evidence
            lines.append(f"  {'FOUND (leak!)' if found else 'not found':<14} {shown!r}")
        lines.append("")
        lines.append("RESULT: " + ("PLAINTEXT LEAKED" if leaked else "none of the searched values appear on the wire"))
    return "\n".join(lines), leaked


def main() -> int:
    p = argparse.ArgumentParser(description="Record and analyze client-server traffic")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("relay")
    r.add_argument("--listen", type=int, default=8444)
    r.add_argument("--forward", default="127.0.0.1:8443")
    r.add_argument("--out", type=Path, default=Path("evidence/wire_capture.bin"))
    r.add_argument("--once", action="store_true", help="stop by itself when the first client connection closes")
    a = sub.add_parser("analyze")
    a.add_argument("capture", type=Path)
    a.add_argument("--find", action="append", default=[], help="text that must NOT appear (repeatable)")
    a.add_argument("--control", action="append", default=None,
                   help="text expected IN CLEAR, to prove the search works (default: localhost, the TLS SNI)")
    a.add_argument("--report", type=Path, help="also write the report to this file")
    args = p.parse_args()

    if args.cmd == "relay":
        host, _, port = args.forward.rpartition(":")
        try:
            asyncio.run(relay(args.listen, host or "127.0.0.1", int(port), args.out, once=args.once))
        except KeyboardInterrupt:
            print("\nRelay stopped.")
        return 0

    if not args.capture.is_file():
        print(f"error: no capture file at {args.capture}", file=sys.stderr)
        return 1
    needles = [n for n in args.find if n.strip()]          # an empty value would "match" everything
    report, leaked = analyze(args.capture, needles, args.control or ["localhost"])
    print(report)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(report + "\n", encoding="utf-8")
        print(f"\nReport written to {args.report}")
    return 2 if leaked else 0


if __name__ == "__main__":
    raise SystemExit(main())
