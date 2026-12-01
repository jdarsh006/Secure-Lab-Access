#!/usr/bin/env python3
"""Create a private lab CA and a TLS 1.3 server certificate signed by it.

Why a CA and not a single self-signed server certificate?
    Clients trust (pin) only ca.crt. The server certificate can then be
    reissued (new hostname, expiry, key rotation) without touching every
    client, and ca.key can be kept off the server once signing is done.

Output (in --out-dir, default ./certs):
    ca.crt       public; give it to every client (TLS_CA_FILE)
    ca.key       PRIVATE; 0600; move it offline after signing
    server.crt   public; leaf certificate, SAN = --hostname / --ip values
    server.key   PRIVATE; 0600; server only (TLS_KEY_FILE)

Keys are ECDSA P-256 with SHA-256 signatures. Every TLS 1.3 stack supports this.

Optional key encryption (read from the environment or .env):
    TLS_KEY_PASSPHRASE  encrypts server.key (the server needs it at startup)
    CA_KEY_PASSPHRASE   encrypts ca.key

Examples:
    python scripts/generate_certs.py
    python scripts/generate_certs.py --hostname lab-gw.local --ip 10.0.0.5
    python scripts/generate_certs.py --force          # overwrite existing files
    python scripts/generate_certs.py --self-test-only # just recheck existing files
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import os
import ssl
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

try:  # python-dotenv is optional for this script
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    load_dotenv = None

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ORG_NAME = "Secure Lab Access"
BACKDATE = dt.timedelta(minutes=5)  # allows for small clock differences between hosts


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _encryption_for(passphrase: str | None) -> serialization.KeySerializationEncryption:
    if passphrase:
        return serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
    return serialization.NoEncryption()


def _write_file(path: Path, data: bytes, *, private: bool, force: bool) -> None:
    """Write a file. Private keys are created with 0600 from the start
    (no window where they are world-readable)."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
    mode = 0o600 if private else 0o644
    fd = os.open(path, flags, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    except Exception:
        path.unlink(missing_ok=True)
        raise
    if os.name == "posix":
        os.chmod(path, mode)  # also fixes the mode if an existing file was overwritten


def _fingerprint(cert: x509.Certificate) -> str:
    raw = cert.fingerprint(hashes.SHA256()).hex().upper()
    return ":".join(raw[i:i + 2] for i in range(0, len(raw), 2))


# ---------------------------------------------------------------------------
# Certificate building
# ---------------------------------------------------------------------------
def build_ca(days: int) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG_NAME),
        x509.NameAttribute(NameOID.COMMON_NAME, f"{ORG_NAME} Root CA"),
    ])
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - BACKDATE)
        .not_valid_after(now + dt.timedelta(days=days))
        # path_length=0: this CA may sign leaf certificates only, not other CAs
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ski, critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def build_server(
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    hostnames: list[str],
    ips: list[str],
    days: int,
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG_NAME),
        x509.NameAttribute(NameOID.COMMON_NAME, hostnames[0]),
    ])
    # Clients check the SAN, not the CN, so every name and IP must be listed here
    san = x509.SubjectAlternativeName(
        [x509.DNSName(h) for h in hostnames]
        + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    )
    ca_ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    now = _now()
    not_after = min(now + dt.timedelta(days=days), ca_cert.not_valid_after_utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - BACKDATE)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(san, critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


# ---------------------------------------------------------------------------
# Self-test: a real TLS 1.3 handshake in memory (no sockets, no network)
# ---------------------------------------------------------------------------
def _contexts(out_dir: Path, key_pass: str | None) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    server_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    server_ctx.load_cert_chain(
        out_dir / "server.crt", out_dir / "server.key", password=key_pass or None
    )

    # PROTOCOL_TLS_CLIENT turns on CERT_REQUIRED and check_hostname by default
    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    client_ctx.load_verify_locations(cafile=out_dir / "ca.crt")
    return server_ctx, client_ctx


def _handshake(server_ctx: ssl.SSLContext, client_ctx: ssl.SSLContext, sni: str) -> ssl.SSLObject:
    c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
    client = client_ctx.wrap_bio(c_in, c_out, server_hostname=sni)
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    done = {"client": False, "server": False}
    for _ in range(16):
        for label, side in (("client", client), ("server", server)):
            if not done[label]:
                try:
                    side.do_handshake()
                    done[label] = True
                except ssl.SSLWantReadError:
                    pass
        s_in.write(c_out.read())
        c_in.write(s_out.read())
        if all(done.values()):
            return client
    raise RuntimeError("handshake did not finish")


def self_test(out_dir: Path, hostname: str, key_pass: str | None) -> bool:
    print("\n[self-test] TLS 1.3 handshake with the generated files")
    try:
        server_ctx, client_ctx = _contexts(out_dir, key_pass)
    except FileNotFoundError as exc:
        print(f"  FAIL  missing file: {exc.filename}")
        return False
    except ssl.SSLError:
        print("  FAIL  could not load server.key / server.crt "
              "(wrong or missing TLS_KEY_PASSPHRASE, or the key and certificate do not match)")
        return False

    client = _handshake(server_ctx, client_ctx, hostname)
    version, cipher = client.version(), client.cipher()[0]
    ok_version = version == "TLSv1.3"
    print(f"  {'PASS' if ok_version else 'FAIL'}  negotiated {version} / {cipher} (SNI={hostname})")

    # Negative check: a wrong hostname must be rejected (shows hostname checking is on)
    try:
        _handshake(server_ctx, client_ctx, "attacker.invalid")
        print("  FAIL  wrong hostname was accepted")
        ok_negative = False
    except ssl.SSLCertVerificationError:
        print("  PASS  wrong hostname rejected (certificate verify failed)")
        ok_negative = True

    return ok_version and ok_negative


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--out-dir", type=Path, default=PROJECT_ROOT / "certs")
    p.add_argument("--hostname", action="append", default=None,
                   help="DNS name for the server SAN (repeatable; default: localhost)")
    p.add_argument("--ip", action="append", default=None,
                   help="IP address for the server SAN (repeatable; default: 127.0.0.1, ::1)")
    p.add_argument("--ca-days", type=int, default=1825, help="CA validity in days (default 5 years)")
    p.add_argument("--server-days", type=int, default=365, help="server certificate validity in days")
    p.add_argument("--force", action="store_true", help="overwrite existing files")
    p.add_argument("--self-test-only", action="store_true",
                   help="skip generation; recheck the files already in --out-dir")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    if load_dotenv is not None:
        load_dotenv(PROJECT_ROOT / ".env")
    server_pass = os.environ.get("TLS_KEY_PASSPHRASE") or None
    ca_pass = os.environ.get("CA_KEY_PASSPHRASE") or None

    hostnames = args.hostname or ["localhost"]
    ips = args.ip or ["127.0.0.1", "::1"]
    for ip in ips:
        ipaddress.ip_address(ip)  # fail early on a typo
    out_dir: Path = args.out_dir.resolve()

    if not ssl.HAS_TLSv1_3:
        print(f"error: {ssl.OPENSSL_VERSION} has no TLS 1.3 support", file=sys.stderr)
        return 1

    if not args.self_test_only:
        targets = [out_dir / n for n in ("ca.key", "ca.crt", "server.key", "server.crt")]
        existing = [t.name for t in targets if t.exists()]
        if existing and not args.force:
            print(f"error: {', '.join(existing)} already exist in {out_dir}; "
                  "use --force to overwrite", file=sys.stderr)
            return 1

        out_dir.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(out_dir, 0o700)

        ca_key, ca_cert = build_ca(args.ca_days)
        srv_key, srv_cert = build_server(ca_key, ca_cert, hostnames, ips, args.server_days)

        pem = serialization.Encoding.PEM
        pkcs8 = serialization.PrivateFormat.PKCS8
        _write_file(out_dir / "ca.key",
                    ca_key.private_bytes(pem, pkcs8, _encryption_for(ca_pass)),
                    private=True, force=args.force)
        _write_file(out_dir / "ca.crt", ca_cert.public_bytes(pem), private=False, force=args.force)
        _write_file(out_dir / "server.key",
                    srv_key.private_bytes(pem, pkcs8, _encryption_for(server_pass)),
                    private=True, force=args.force)
        _write_file(out_dir / "server.crt", srv_cert.public_bytes(pem), private=False, force=args.force)

        print(f"Wrote certificates to {out_dir}")
        print(f"  CA        : {ca_cert.subject.rfc4514_string()}")
        print(f"              valid until {ca_cert.not_valid_after_utc:%Y-%m-%d}")
        print(f"              SHA-256 {_fingerprint(ca_cert)}")
        print(f"  Server    : SAN DNS={hostnames} IP={ips}")
        print(f"              valid until {srv_cert.not_valid_after_utc:%Y-%m-%d}")
        print(f"  server.key: {'encrypted' if server_pass else 'unencrypted'} (0600)")
        print(f"  ca.key    : {'encrypted' if ca_pass else 'unencrypted'} (0600)")
        print("\nNext steps:")
        print("  1. Give ca.crt to clients; check the SHA-256 fingerprint above over a trusted channel.")
        print("  2. Move ca.key off this machine (you only need it to reissue server.crt).")

    if not self_test(out_dir, hostnames[0], server_pass):
        print("\nSelf-test FAILED", file=sys.stderr)
        return 2
    print("\nSelf-test passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
