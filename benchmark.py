"""Benchmark: file size vs. crypto time vs. transfer time.

    python benchmark.py                                   # 1 KiB .. 64 MiB, 3 repeats
    python benchmark.py --sizes 1K,1M,16M --repeats 5 --chunk 64K
    python benchmark.py --no-chart

For each file size it measures, separately:

  crypto only (no network, no disk)
    envelope_ms     AES-256-GCM seal (client) + open (server) of every chunk
    at_rest_enc_ms  chunked AES-256-GCM encryption for storage (server, upload)
    at_rest_dec_ms  the matching decryption (server, download)
    sha256_ms       one SHA-256 pass over the file (done twice per transfer:
                    once by the client, once by the server)
  TLS-only baseline
    tls_only_ms     the same bytes, chunk size and per-chunk acks over a bare
                    TLS 1.3 connection: transport cost without any app layer
  full system (real server, real client library, real Argon2id login)
    upload_ms / download_ms   end to end, including envelopes, the
                    per-request session check, RBAC, disk encryption, fsync and audit

Derived: crypto_upload_ms = envelope + at_rest_enc + 2 x sha256, and the
matching crypto_download_ms. upload_ms - crypto_upload_ms is roughly the
non-crypto cost (TLS, round trips, SQLite, disk, audit).

Everything runs on localhost in one process, so client and server share the
CPU and there is no network latency. The numbers isolate CPU and protocol
cost, not network bandwidth.

Outputs (requirements doc 4.9: raw data, variation, environment):
  benchmark_results.csv              raw: one row per run
  benchmark_results_summary.csv      n, median, mean, SD, min, max, CV% per size and metric
  benchmark_results_environment.json OS, CPU, Python, OpenSSL, package versions, controls
  benchmark_results.png              medians with min-max whiskers (needs matplotlib)

Why 5 repeats by default: the median of 5 is robust to one outlier run
(a GC pause, a disk flush), and the summary prints each metric's coefficient
of variation. If any CV for files of 1 MiB or more exceeds 10%, the script says
so; rerun with more repeats (e.g. --repeats 10) and report the higher count.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import io
import os
import platform
import secrets
import ssl
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import config  # noqa: E402
import crypto_engine as ce  # noqa: E402
import server as srvmod  # noqa: E402
from audit import AuditLogger  # noqa: E402
from client import ClientConfig, LabClient  # noqa: E402
from protocol import FRAME_PLAIN, read_frame, write_frame  # noqa: E402
from storage import Role, Storage  # noqa: E402

MiB = 1024 * 1024
BENCH_USER, BENCH_PW = "perfuser", "Throughput-Gauge-2026!"
FIELDS = ["size_bytes", "size_label", "repeat", "chunks",
          "envelope_ms", "at_rest_enc_ms", "at_rest_dec_ms", "sha256_ms",
          "crypto_upload_ms", "crypto_download_ms", "tls_only_ms", "upload_ms", "download_ms",
          "upload_mib_s", "download_mib_s", "tls_only_mib_s",
          "envelope_overhead_bytes", "at_rest_overhead_bytes"]


def parse_size(text: str) -> int:
    t = text.strip().upper().removesuffix("IB").removesuffix("B")
    mult = {"K": 1024, "M": MiB, "G": 1024 * MiB}.get(t[-1:], 1)
    return int(float(t[:-1] if t[-1:] in "KMG" else t) * mult)


def label(n: int) -> str:
    for unit, size in (("GiB", 1024 * MiB), ("MiB", MiB), ("KiB", 1024)):
        if n >= size:
            v = n / size
            return f"{v:g} {unit}"
    return f"{n} B"


def ms_since(t0: float) -> float:
    return (time.perf_counter() - t0) * 1000


def mib_s(size: int, ms: float) -> float:
    return (size / MiB) / (ms / 1000) if ms > 0 else 0.0


# ---------------------------------------------------------------------------
# Measurements
# ---------------------------------------------------------------------------
def measure_crypto(data: bytes, chunk: int, master_key: bytes) -> dict:
    pieces = [data[i:i + chunk] for i in range(0, len(data), chunk)] or [b""]

    sid, key = ce.generate_session_credentials()
    sender = ce.SecureChannel(sid, key, is_server=False)
    receiver = ce.SecureChannel(sid, key, is_server=True)
    overhead = 0
    t0 = time.perf_counter()
    for p in pieces:
        frame = sender.seal("UPLOAD_CHUNK", p)
        receiver.open(frame)
        overhead += len(frame) - len(p)
    envelope_ms = ms_since(t0)

    rid = secrets.token_bytes(16)
    buf = io.BytesIO()
    t0 = time.perf_counter()
    enc = ce.FileEncryptor(master_key, rid, buf, chunk_size=chunk)
    for p in pieces:
        enc.update(p)
    enc.finalize()
    at_rest_enc_ms = ms_since(t0)
    at_rest_overhead = len(buf.getvalue()) - len(data)

    buf.seek(0)
    t0 = time.perf_counter()
    for _ in ce.decrypt_file_stream(master_key, rid, buf):
        pass
    at_rest_dec_ms = ms_since(t0)

    t0 = time.perf_counter()
    hashlib.sha256(data).digest()
    sha_ms = ms_since(t0)

    return {"chunks": len(pieces), "envelope_ms": envelope_ms, "at_rest_enc_ms": at_rest_enc_ms,
            "at_rest_dec_ms": at_rest_dec_ms, "sha256_ms": sha_ms,
            "crypto_upload_ms": envelope_ms + at_rest_enc_ms + 2 * sha_ms,
            "crypto_download_ms": envelope_ms + at_rest_dec_ms + 2 * sha_ms,
            "envelope_overhead_bytes": overhead, "at_rest_overhead_bytes": at_rest_overhead}


async def start_tls_echo(ctx: ssl.SSLContext, max_body: int) -> asyncio.Server:
    """Bare TLS 1.3 server: reads a frame and acks it with one byte. No app layer."""
    async def handle(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            while True:
                await read_frame(r, max_body)
                await write_frame(w, FRAME_PLAIN, b"\x01")
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
            pass
        finally:
            w.close()
    return await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ctx)


async def tls_only_transfer(r: asyncio.StreamReader, w: asyncio.StreamWriter, data: bytes, chunk: int) -> float:
    t0 = time.perf_counter()
    for off in range(0, max(len(data), 1), chunk):
        await write_frame(w, FRAME_PLAIN, data[off:off + chunk])
        await read_frame(r, 16)
    return ms_since(t0)


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------
async def run(sizes: list[int], repeats: int, chunk: int) -> list[dict]:
    rows: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="slab-bench-") as tmp_s:
        tmp = Path(tmp_s)
        certs = tmp / "certs"
        subprocess.run([sys.executable, str(ROOT / "scripts/generate_certs.py"), "--out-dir", str(certs)],
                       check=True, capture_output=True)
        settings = config.Settings.from_mapping({
            "FILE_ENCRYPTION_KEY": secrets.token_hex(32), "AUDIT_HMAC_KEY": secrets.token_hex(32),
            "TLS_CA_FILE": str(certs / "ca.crt"), "TLS_CERT_FILE": str(certs / "server.crt"),
            "TLS_KEY_FILE": str(certs / "server.key"),
            "DB_PATH": str(tmp / "lab.db"), "STORAGE_DIR": str(tmp / "files"),
            "AUDIT_LOG_PATH": str(tmp / "audit.jsonl"),
            "FILE_CHUNK_BYTES": str(chunk), "MAX_FRAME_BYTES": str(max(65_536, chunk + 65_536)),
            "MAX_UPLOAD_BYTES": str(max(sizes) + 1), "SESSION_TTL_SECONDS": "86400",
        })
        storage = Storage.open(settings)
        audit = AuditLogger(settings.audit_log_path, settings.audit_hmac_key)
        storage.users.enroll_user(BENCH_USER, BENCH_PW, Role.RESEARCHER)
        lab = srvmod.LabServer(settings, storage, audit)
        server = await lab.start("127.0.0.1", 0)
        echo = await start_tls_echo(lab.build_ssl_context(), chunk + 1024)

        cfg = ClientConfig(host="127.0.0.1", port=server.sockets[0].getsockname()[1],
                           ca_file=certs / "ca.crt", server_name="localhost", timeout_s=300)
        client = LabClient(cfg)
        t0 = time.perf_counter()
        await client.login(BENCH_USER, BENCH_PW)
        login_ms = ms_since(t0)

        cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        cctx.minimum_version = ssl.TLSVersion.TLSv1_3
        cctx.load_verify_locations(certs / "ca.crt")
        er, ew = await asyncio.open_connection("127.0.0.1", echo.sockets[0].getsockname()[1],
                                               ssl=cctx, server_hostname="localhost")
        crypto_key = secrets.token_bytes(32)

        print(f"Login (Argon2id t={settings.argon2_time_cost}, m={settings.argon2_memory_cost_kib} KiB, "
              f"p={settings.argon2_parallelism}) + session setup: {login_ms:.0f} ms")
        print(f"Channel: {client.tls_version} {client.tls_cipher} + AES-256-GCM envelopes, chunk {label(chunk)}\n")

        try:
            for size in sizes:
                data = os.urandom(size)
                src = tmp / f"src-{size}.bin"
                src.write_bytes(data)
                digest = hashlib.sha256(data).hexdigest()
                for rep in range(1, repeats + 1):
                    name = f"bench-{size}-{rep}.bin"
                    row: dict = {"size_bytes": size, "size_label": label(size), "repeat": rep}
                    row.update(measure_crypto(data, chunk, crypto_key))
                    row["tls_only_ms"] = await tls_only_transfer(er, ew, data, chunk)

                    t0 = time.perf_counter()
                    await client.upload(src, name)
                    row["upload_ms"] = ms_since(t0)
                    dst = tmp / "download.bin"
                    t0 = time.perf_counter()
                    await client.download(name, dst, overwrite=True)
                    row["download_ms"] = ms_since(t0)
                    if hashlib.sha256(dst.read_bytes()).hexdigest() != digest:
                        raise RuntimeError(f"downloaded file differs for {name}")
                    await asyncio.to_thread(storage.files.delete, name)   # keep disk usage flat

                    row["upload_mib_s"] = mib_s(size, row["upload_ms"])
                    row["download_mib_s"] = mib_s(size, row["download_ms"])
                    row["tls_only_mib_s"] = mib_s(size, row["tls_only_ms"])
                    rows.append(row)
                    print(f"  {label(size):>8}  run {rep}/{repeats}: upload {row['upload_ms']:9.1f} ms   "
                          f"download {row['download_ms']:9.1f} ms   crypto(up) {row['crypto_upload_ms']:8.1f} ms   "
                          f"TLS-only {row['tls_only_ms']:8.1f} ms", flush=True)
                src.unlink()
        finally:
            ew.close()
            await client.close()
            echo.close()
            await lab.shutdown(server, 5)
            audit.close()
            storage.close()
    return rows


TIME_METRICS = ["upload_ms", "download_ms", "tls_only_ms", "crypto_upload_ms", "crypto_download_ms",
                "envelope_ms", "at_rest_enc_ms", "at_rest_dec_ms", "sha256_ms"]
CV_WARN_PCT = 10.0   # above this, the run-to-run spread is large enough to ask for more repeats


def medians(rows: list[dict]) -> list[dict]:
    """Per size: the median of every field, plus mean, sample SD, min, max and CV for time metrics."""
    out = []
    for size in sorted({r["size_bytes"] for r in rows}):
        group = [r for r in rows if r["size_bytes"] == size]
        m = {"size_bytes": size, "size_label": group[0]["size_label"], "chunks": group[0]["chunks"], "n": len(group)}
        for k in FIELDS[4:]:
            m[k] = statistics.median(r[k] for r in group)
        for k in TIME_METRICS:
            vals = [r[k] for r in group]
            mean = statistics.fmean(vals)
            sd = statistics.stdev(vals) if len(vals) > 1 else 0.0
            m.update({f"{k}_mean": mean, f"{k}_sd": sd, f"{k}_min": min(vals), f"{k}_max": max(vals),
                      f"{k}_cv": 100 * sd / mean if mean else 0.0})
        out.append(m)
    return out


def write_summary_csv(med: list[dict], path: Path) -> None:
    """One row per size x metric: n, median, mean, SD, min, max, CV%. The raw runs stay in the main CSV."""
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["size_bytes", "size_label", "metric", "n", "median_ms", "mean_ms", "sd_ms", "min_ms", "max_ms",
                    "cv_pct"])
        for m in med:
            for k in TIME_METRICS:
                w.writerow([m["size_bytes"], m["size_label"], k, m["n"], round(m[k], 3), round(m[f"{k}_mean"], 3),
                            round(m[f"{k}_sd"], 3), round(m[f"{k}_min"], 3), round(m[f"{k}_max"], 3),
                            round(m[f"{k}_cv"], 1)])


def write_environment(path: Path, sizes: list[int], repeats: int, chunk: int) -> None:
    """Record the test environment (requirements doc 4.9) next to the results."""
    import json
    from importlib.metadata import PackageNotFoundError, version

    def ver(pkg: str) -> str:
        try:
            return version(pkg)
        except PackageNotFoundError:
            return "not installed"

    env = {
        "recorded_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "os": platform.platform(), "machine": platform.machine(), "processor": platform.processor(),
        "cpu_count": os.cpu_count(), "python": platform.python_version(), "openssl": ssl.OPENSSL_VERSION,
        "packages": {p: ver(p) for p in ("cryptography", "argon2-cffi", "python-dotenv", "matplotlib")},
        "network": "localhost loopback; client and server in one process",
        "independent_variable": "file size (bytes)",
        "dependent_measures": "time per transfer (ms), throughput (MiB/s), byte overhead",
        "controls": "same chunk size, same keys, same process, random file content, one warm-up login",
        "sizes": sizes, "repeats": repeats, "chunk_bytes": chunk,
    }
    path.write_text(json.dumps(env, indent=2) + "\n", encoding="utf-8")


def print_summary(med: list[dict]) -> None:
    head = (f"{'size':>9} {'chunks':>6} | {'crypto up':>10} {'TLS-only':>10} {'upload':>10} {'download':>10} | "
            f"{'up MiB/s':>9} {'down MiB/s':>10} {'TLS MiB/s':>9} | {'crypto % of up':>14} {'envelope ovh':>12}")
    print(f"\nMedian of {med[0]['n']} repeats (ms unless noted)")
    print(head)
    print("-" * len(head))
    for m in med:
        share = 100 * m["crypto_upload_ms"] / m["upload_ms"] if m["upload_ms"] else 0
        print(f"{m['size_label']:>9} {m['chunks']:>6} | {m['crypto_upload_ms']:>10.2f} {m['tls_only_ms']:>10.2f} "
              f"{m['upload_ms']:>10.2f} {m['download_ms']:>10.2f} | {m['upload_mib_s']:>9.1f} "
              f"{m['download_mib_s']:>10.1f} {m['tls_only_mib_s']:>9.1f} | {share:>13.1f}% "
              f"{int(m['envelope_overhead_bytes']):>10} B")

    print("\nVariation across repeats: mean +/- sample SD (ms), coefficient of variation")
    print(f"{'size':>9} | {'upload':>24} | {'download':>24} | {'TLS-only':>24}")
    noisy = []
    for m in med:
        cells = []
        for k in ("upload_ms", "download_ms", "tls_only_ms"):
            cells.append(f"{m[f'{k}_mean']:>9.2f} +/- {m[f'{k}_sd']:>6.2f} ({m[f'{k}_cv']:>4.1f}%)")
            if m["size_bytes"] >= MiB and m[f"{k}_cv"] > CV_WARN_PCT:
                noisy.append(f"{m['size_label']} {k}")
        print(f"{m['size_label']:>9} | " + " | ".join(cells))
    if noisy:
        print(f"\nNOTE: CV above {CV_WARN_PCT:.0f}% for files of 1 MiB or more ({', '.join(noisy)}). "
              "Close other programs and rerun with more repeats, e.g. --repeats 10.")
    else:
        print(f"\nAll CVs for files of 1 MiB or more are within {CV_WARN_PCT:.0f}%: the repeat count is sufficient.")


# ---------------------------------------------------------------------------
# Chart (static PNG; the CSV is the table view)
# ---------------------------------------------------------------------------
# Reference palette, slots 1-4 in fixed order, validated for light mode (adjacent CVD dE >= 9.1).
# Aqua and yellow are under 3:1 on the surface, so every series also gets a marker shape and a
# direct label (the "relief" rule).
SURFACE, INK, INK2, GRID, AXIS = "#fcfcfb", "#0b0b0b", "#52514e", "#e9e8e4", "#c9c8c2"
SERIES = [  # key, label, colour, marker
    ("upload_ms", "Upload (full system)", "#2a78d6", "o"),
    ("download_ms", "Download (full system)", "#eb6834", "s"),
    ("tls_only_ms", "TLS 1.3 only (baseline)", "#1baf7a", "^"),
    ("crypto_upload_ms", "App-layer crypto (upload path)", "#eda100", "D"),
]


def _spread(ys: list[float], min_ratio: float, log: bool) -> list[float]:
    """Nudge label y-positions apart so end labels don't collide."""
    order = sorted(range(len(ys)), key=lambda i: ys[i])
    placed = list(ys)
    for a, b in zip(order, order[1:]):
        if log and placed[b] < placed[a] * min_ratio:
            placed[b] = placed[a] * min_ratio
        elif not log and placed[b] < placed[a] + min_ratio:
            placed[b] = placed[a] + min_ratio
    return placed


def draw_chart(med: list[dict], path: Path, chunk: int, repeats: int) -> bool:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from matplotlib.ticker import FixedLocator, FuncFormatter, NullLocator
    except ImportError:
        print("matplotlib not installed: skipping chart (pip install matplotlib)")
        return False

    xs = [m["size_bytes"] for m in med]
    plt.rcParams.update({"font.size": 9.5, "axes.edgecolor": AXIS, "axes.labelcolor": INK2,
                         "xtick.color": INK2, "ytick.color": INK2, "text.color": INK})
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5.8), facecolor=SURFACE)
    fig.subplots_adjust(left=0.06, right=0.86, top=0.75, bottom=0.12, wspace=0.42)

    def tput(m: dict, ms: float) -> float:
        return (m["size_bytes"] / MiB) / (ms / 1000) if ms else 0.0

    # Each panel: value, then the whisker's low and high end (fastest / slowest run)
    panels = [
        (ax1, "Time to transfer one file", "milliseconds (log scale)", True,
         lambda m, k: m[k], lambda m, k: m[f"{k}_min"], lambda m, k: m[f"{k}_max"]),
        (ax2, "Throughput", "MiB/s", False,
         lambda m, k: tput(m, m[k]), lambda m, k: tput(m, m[f"{k}_max"]), lambda m, k: tput(m, m[f"{k}_min"])),
    ]
    for ax, title, ylabel, logy, fn, lo_fn, hi_fn in panels:
        ax.set_facecolor(SURFACE)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        ax.set_xscale("log")
        if logy:
            ax.set_yscale("log")
        ax.grid(axis="y", color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
        ends = []
        for key, name, colour, marker in SERIES:
            ys = [fn(m, key) for m in med]
            ax.vlines(xs, [lo_fn(m, key) for m in med], [hi_fn(m, key) for m in med],
                      color=colour, linewidth=1.1, alpha=0.9, zorder=2)
            ax.plot(xs, ys, color=colour, linewidth=1.6, marker=marker, markersize=6.5,
                    markeredgecolor=SURFACE, markeredgewidth=1.2, label=name, zorder=3)
            ends.append(ys[-1])
        if not logy:
            ax.set_ylim(bottom=0)
        # Direct labels at the right-hand end, in text ink (identity by position + marker)
        ylo, yhi = ax.get_ylim()
        gap = 1.32 if logy else (yhi - ylo) * 0.065
        for (key, name, colour, marker), y in zip(SERIES, _spread(ends, gap, logy)):
            ax.plot([xs[-1] * 1.55], [y], marker=marker, color=colour, markersize=5.5,
                    markeredgecolor=SURFACE, markeredgewidth=1, clip_on=False, zorder=4)
            ax.annotate(name.split(" (")[0], (xs[-1] * 1.85, y), va="center", fontsize=8.5,
                        color=INK2, annotation_clip=False)
        ax.xaxis.set_major_locator(FixedLocator(xs))
        ax.xaxis.set_minor_locator(NullLocator())
        ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: label(int(round(v)))))
        ax.set_xlim(xs[0] / 1.5, xs[-1] * 1.25)
        ax.set_xlabel("file size")
        ax.set_ylabel(ylabel)
        ax.set_title(title, loc="left", fontsize=11, color=INK, pad=10, fontweight="bold")
        ax.tick_params(length=0)

    fig.text(0.06, 0.955, "Secure Lab Access: file size vs. crypto and transfer time",
             fontsize=13.5, fontweight="bold", color=INK)
    env = (f"Localhost, one process. Points: median of {repeats} runs; whiskers: fastest to slowest run. "
           f"Chunk {label(chunk)}. Python {platform.python_version()}, {ssl.OPENSSL_VERSION}, {os.cpu_count()} CPUs.")
    fig.text(0.06, 0.915, env, fontsize=9, color=INK2)
    handles, labels_ = ax1.get_legend_handles_labels()
    fig.legend(handles, labels_, loc="upper left", bbox_to_anchor=(0.055, 0.90), ncol=4, frameon=False,
               fontsize=9, labelcolor=INK2, handlelength=2.2, columnspacing=1.6)
    fig.savefig(path, dpi=150, facecolor=SURFACE)
    plt.close(fig)
    return True


def main() -> int:
    p = argparse.ArgumentParser(description="Benchmark Secure Lab Access crypto and transfer cost")
    p.add_argument("--sizes", default="1K,16K,256K,1M,4M,16M,64M", help="comma-separated, e.g. 1K,1M,16M")
    p.add_argument("--repeats", type=int, default=5,
                   help="runs per size (default 5; rerun with more if a CV warning appears)")
    p.add_argument("--chunk", default="256K", help="FILE_CHUNK_BYTES to use (default 256K)")
    p.add_argument("--out", type=Path, default=ROOT / "benchmark_results.csv")
    p.add_argument("--chart", type=Path, default=ROOT / "benchmark_results.png")
    p.add_argument("--no-chart", action="store_true")
    args = p.parse_args()

    sizes = sorted(parse_size(s) for s in args.sizes.split(","))
    chunk = parse_size(args.chunk)
    if args.repeats < 1 or chunk < 4096 or not sizes or sizes[0] <= 0:
        p.error("need repeats >= 1, chunk >= 4K and positive sizes")

    rows = asyncio.run(run(sizes, args.repeats, chunk))
    with open(args.out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()
        for r in rows:
            w.writerow({k: (round(v, 3) if isinstance(v, float) else v) for k, v in r.items()})
    med = medians(rows)
    print_summary(med)
    summary_path = args.out.with_name(args.out.stem + "_summary.csv")
    env_path = args.out.with_name(args.out.stem + "_environment.json")
    write_summary_csv(med, summary_path)
    write_environment(env_path, sizes, args.repeats, chunk)
    print(f"\nCSV:   {args.out}  (raw: one row per run)")
    print(f"Stats: {summary_path}  (n, median, mean, SD, min, max, CV per size and metric)")
    print(f"Env:   {env_path}")
    if not args.no_chart and draw_chart(med, args.chart, chunk, args.repeats):
        print(f"Chart: {args.chart}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
