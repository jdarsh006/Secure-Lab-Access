# Cryptography-Based Secure Network Access System

A laboratory-scale client–server system in Python. Lab members log in, then
read, upload and delete research files, exchange messages, and (depending on
role) review audit logs or manage users. Every message is protected twice:

1. **TLS 1.3** (`asyncio` + `ssl`, private lab CA, TLS 1.3 only), and
2. an **application-layer AES-256-GCM envelope** that binds each message to its
   session, sequence number, timestamp and operation, so messages can't be
   tampered with, replayed, reordered or reflected.

Passwords are hashed with **Argon2id**, files are **encrypted at rest**, access
is controlled by **default-deny RBAC**, and every security-relevant event goes
to a **privacy-preserving, tamper-evident audit log**.

> **Experimental notice (requirement A-SR-02).** Key establishment and
> transport security rely on standard TLS 1.3. The application-layer envelope
> is a custom *teaching* protocol built from standard primitives (AES-256-GCM,
> HKDF-SHA256). It is experimental, has had no independent security review,
> and is **not production-ready**.

---

## 1. Requirements met

| Requirement | Where | How |
|---|---|---|
| TLS 1.3 client–server | `server.py`, `client.py`, `scripts/generate_certs.py` | TLS 1.3 only (min = max), private CA, hostname checked, no session tickets |
| AES-256-GCM application envelope | `crypto_engine.py` | Whole header used as AAD; plaintext only after the tag verifies |
| Argon2id with per-password salt | `storage.py` | `argon2-cffi` `PasswordHasher(type=ID)`, 16-byte random salt per hash |
| CSPRNG | `crypto_engine.py`, `scripts/` | `secrets.token_bytes` for session IDs, keys and salts |
| Secrets in `.env`, never hard-coded | `config.py`, `.env.example` | Startup fails if keys are missing or weak; keys hidden from `repr` |
| Generic login errors | `server.py` | Wrong password, unknown user, lockout and disabled account all get `Authentication failed.` |
| Rate limiting / lockout | `storage.py` (`LoginThrottle`) | 5 failures → 60 s lockout per username; 20 per IP |
| 256-bit `session_id` + `session_key`, TTL, logout, invalidation | `storage.py`, `server.py` | DB stores only SHA-256(session_id); keys live only in memory; checked on every request |
| 96-bit counter nonce (4-byte direction + 8-byte seq) | `crypto_engine.py` | Never sent, rebuilt from the authenticated header; one HKDF key per direction |
| AAD = session_id, seq, timestamp, operation | `crypto_engine.py` | Any header change fails the tag |
| Anti-replay; tag verified before parsing or acting | `crypto_engine.py`, `server.py` | Order: tag → replay → timestamp → session → RBAC → parse → execute |
| RBAC: 3 roles × 5 operations, default deny | `rbac.py` | Read-only tables; unknown role or operation is denied |
| Audit log without payloads, passwords or keys | `audit.py` | Allowlisted fields, keyed pseudonyms, HMAC hash chain |
| 8 test scenarios | `tests/test_scenarios.py` | Real server and client over TLS; each scenario checks its audit record |
| Size vs. crypto/transfer time | `benchmark.py` | CSV and chart: crypto-only vs. bare TLS vs. full system |

### RBAC matrix

| Operation | Researcher | Lab_Manager | Admin |
|---|:-:|:-:|:-:|
| READ_RESOURCE | ✔ | ✔ | ✔ |
| UPLOAD_RESOURCE | ✔ | ✔ | ✔ |
| DELETE_RESOURCE | ✘ | ✔ | ✔ |
| VIEW_AUDIT_LOGS | ✘ | ✔ | ✔ |
| MANAGE_USERS | ✘ | ✘ | ✔ |

---

## 2. Project structure

```
secure-lab-access/
├── README.md
├── requirements.txt
├── .env.example            # configuration template (copied to .env, which is never committed)
├── .gitignore
├── .gitattributes          # keeps the .bat files' Windows line endings
├── 1_setup_and_test.bat … 11_update_github.bat   # Windows double-click helpers (section 3)
├── config.py               # loads and validates .env
├── crypto_engine.py        # AES-256-GCM envelope, nonces, anti-replay, file encryption at rest
├── storage.py              # SQLite schema, Argon2id users, lockout, sessions, encrypted file store
├── protocol.py             # framing and operation codes
├── rbac.py                 # default-deny role/permission tables
├── audit.py                # tamper-evident JSON-Lines audit log (+ verify/tail CLI)
├── server.py               # asyncio TLS 1.3 server (+ --init-admin)
├── client.py               # interactive client shell + async client library
├── benchmark.py            # file size vs. crypto/transfer time
├── scripts/
│   ├── generate_certs.py   # private lab CA + server certificate, with a TLS 1.3 self-test
│   ├── generate_secrets.py # writes .env with fresh 256-bit keys
│   ├── seed_demo.py        # loads non-sensitive demo users and synthetic files
│   ├── wire_tap.py         # records traffic and proves it is unreadable (A-FR-05 evidence)
│   └── release_check.py    # pre-release scan for secrets, private keys and runtime files
├── sample_data/            # the synthetic files seed_demo.py loads (created on first run)
├── docs/                   # proposal, requirements, test plan, design artefacts, final report,
│                           #   user/admin guide, demo script, declaration (PDF)
├── evidence/               # test, wire, audit, benchmark and release-check outputs
└── tests/
    └── test_scenarios.py   # the 8 required scenarios + supporting checks
```

Created at runtime (git-ignored): `.env`, `certs/`, `var/lab.db`, `var/storage/`, `var/logs/audit.jsonl`.
Evidence you generate (submit it): `evidence/` (see `evidence/README.md` for each file).
Release leftovers (git-ignored): `release/`, `check.csv`, `demo-copy*.csv`, videos.

---

## 3. Setup

Needs **Python 3.11 or newer**; older versions stop with a clear message.
Developed and tested on Python 3.13. Record the exact version you ran
(`python --version`) in your report.

### Windows: double-click scripts (easiest)

Every step has a `.bat` file in the project folder. Double-click them in order:

| Script | What it does |
|---|---|
| `1_setup_and_test.bat` | Creates `.venv`, installs packages, creates `.env` and certificates, runs the tests into `evidence\test_report.txt` |
| `2_create_admin.bat` | Creates the first Admin (asks for a username and a hidden password) |
| `3_load_demo_data.bat` | Loads the demo accounts and synthetic files (prints the demo passwords once) |
| `4_start_server.bat` | Starts the server; leave the window open |
| `5_start_client.bat` | Opens the client shell |
| `6_wire_evidence.bat` | Records a client session through the relay and writes `evidence\wire_report.txt` |
| `7_run_benchmark.bat` | Runs the benchmark into `evidence\` |
| `7b_run_benchmark_10_repeats.bat` | Runs the benchmark with 10 repeats into `evidence\benchmark_r10_results.*` (the results used in the report) |
| `8_verify_audit_log.bat` | Checks the audit chain and saves `evidence\audit_verify.txt` |
| `9_attack_demo.bat` | For the live demo: runs the 9 attack tests verbosely, then prints the saved wire report |
| `10_make_release.bat` | Checks for secrets, then creates the Git repository, commits, tags `v1.0`, builds `release\secure-lab-access-v1.0.zip`, and can upload to GitHub |
| `11_update_github.bat` | After a release: checks for secrets again, commits any changed files and pushes them to GitHub (release tags unchanged) |

The scripts are safe to run again: existing `.env`, certificates and data are kept.

### Windows (PowerShell)

```powershell
cd secure-lab-access
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # if blocked: Set-ExecutionPolicy -Scope Process Bypass
pip install -r requirements.txt
python scripts\generate_secrets.py --output .env
python scripts\generate_certs.py
python server.py --init-admin
```

### macOS / Linux

```bash
cd secure-lab-access
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python scripts/generate_secrets.py --output .env
python scripts/generate_certs.py
python server.py --init-admin
```

`generate_certs.py` ends with a self-test that performs a real TLS 1.3
handshake. It should print `Self-test passed.` `--init-admin` asks for an
admin username and password (min 12 characters; the password must not contain
the username).

### Sample data (optional, recommended for demos)

```
python scripts/seed_demo.py
```

This creates three demo accounts, one per role (`demo_researcher`,
`demo_manager`, `demo_admin`), and loads three synthetic files (plate-reader
readings, a sensor log, a made-up protocol) owned by `demo_researcher`. It
contains no real or personal data. Random passwords are printed **once**; only
their Argon2id hashes are stored. Plain copies of the files go to `sample_data/`.
Running it again skips anything that already exists.

---

## 4. Running

**Terminal 1 (server):**
```
python server.py
```
Stop it with Ctrl+C. Shutdown is graceful: live sessions are revoked and logged.

**Terminal 2 (client):**
```
python client.py --user <admin-username>
```

| Command | What it does | Permission |
|---|---|---|
| `login <user>` / `logout` / `whoami` / `ping` | session | any |
| `msg <text>` | encrypted message with a verified SHA-256 receipt | any |
| `ls` / `download <name> [path] [--force]` | list / download (verified before saving) | READ_RESOURCE |
| `upload <path> [name]` | upload | UPLOAD_RESOURCE |
| `rm <name>` | delete | DELETE_RESOURCE |
| `audit [-n N] [--event EVENT]` | view audit log and chain status | VIEW_AUDIT_LOGS |
| `users list \| add <u> <role> \| disable <u> \| enable <u> \| role <u> <role> \| passwd <u>` | user management | MANAGE_USERS |
| `help`, `quit` | | |

### Quick manual demo

1. As the admin: `users add alice Researcher` and `users add bob Lab_Manager`.
2. In a second client, `login alice`, then `upload README.md notes.md`, `ls`,
   `download notes.md copy.md`, `msg hello`.
3. Still as alice, `rm notes.md` → **forbidden** (RBAC).
4. `login alice` with a wrong password five times → the correct password is
   refused for 60 s, with the same generic message every time.
5. As the admin, `users disable alice` → alice's next command fails with
   `session_invalid`.
6. As bob, `audit -n 30` → every event above, with no passwords or contents.

Tampering, replay, expiry and corrupted transfers can't be done by hand from
the shell. They are demonstrated by the automated tests (section 5).

---

## 5. Verifying

### Automated scenario tests

```
pytest -v tests/
```

Expected: **35 passed**. Each test starts its own real TLS server with a
temporary database, file store, audit log and certificates, so it doesn't touch
your `var/` data.

| # | Scenario | Test(s) |
|---|---|---|
| S1 | Valid access | `test_s1_valid_access` |
| S2 | Denied RBAC | `test_s2_rbac_denied`, `test_rbac_matrix` (15 cases), `test_rbac_default_deny` |
| S3 | Wrong password | `test_s3_wrong_password_generic_and_lockout` |
| S4 | Tampered ciphertext | `test_s4_tampered_ciphertext_rejected_before_execution`, `test_security_failures_revoke_session_after_three` |
| S5 | Replay attack | `test_s5_replay_rejected` |
| S6 | Expired session | `test_s6_expired_session` |
| S7 | Corrupted file in transit | `test_s7_corrupted_upload_in_transit`, `test_s7_corrupted_download_in_transit`, `test_s7_upload_hash_mismatch_and_at_rest_corruption` |
| S8 | Disabled account with an active session | `test_s8_disabled_account_with_active_session` |
| – | Logout audited and revoked (A-FR-06, A-SR-08) | `test_logout_revokes_session_and_is_logged` |
| – | Admin reviews decisions without plaintext (A-FR-07) | `test_admin_reviews_audit_log_without_plaintext` |
| – | Passwords stored only as salted Argon2id (A-SR-03) | `test_passwords_stored_as_argon2id` |
| – | TLS 1.2 refused, wrong hostname, plaintext after login, audit privacy and tamper evidence, nonce layout | remaining tests |

To save the output as evidence: `pytest -v tests/ > evidence/test_report.txt`

### Packet / wire evidence (A-FR-05)

`scripts/wire_tap.py` is a passive relay that records every byte between the
client and the server (it holds no keys and changes nothing), then analyzes
the capture. It works on any OS, without Wireshark.

```
# terminal 1: python server.py
# terminal 2:
python scripts/wire_tap.py relay --listen 8444 --forward 127.0.0.1:8443 --out evidence/wire_capture.bin
# terminal 3: connect THROUGH the relay, then log in, msg, upload, download, logout
python client.py --port 8444 --user demo_researcher
# stop the relay (Ctrl+C), then:
python scripts/wire_tap.py analyze evidence/wire_capture.bin --find "<the password you typed>" --find "<your msg text>" --find "absorbance_450nm" --report evidence/wire_report.txt
```

The report shows the negotiated version (TLS 1.3), the TLS record types seen
(handshake, then Application Data only) and, for each `--find` value, whether
it appears on the wire. A positive control (`localhost`, the server name,
which TLS 1.3 sends unencrypted) proves the search works. Values are masked
in the report, so it is safe to submit. Wireshark users: filter
`tcp.port == 8443` and you'll see the same picture.

### Audit log

```
python audit.py verify          # OK: N records, last seq N   (or BROKEN: line X ...)
python audit.py tail -n 20
python audit.py tail --event ACCESS_DENIED
```

### Benchmark

```
python benchmark.py --out evidence/benchmark_results.csv --chart evidence/benchmark_results.png
python benchmark.py --sizes 1K,1M,16M --repeats 10    # custom sweep
```

Default: 1 KiB to 64 MiB, 5 repeats each (a few minutes). Outputs:

| File | Contents |
|---|---|
| `benchmark_results.csv` | Raw data, one row per run |
| `benchmark_results_summary.csv` | n, median, mean, SD, min, max and CV% per size and metric |
| `benchmark_results_environment.json` | OS, CPU, Python, OpenSSL, package versions, variables and controls |
| `benchmark_results.png` | Medians with min–max whiskers |

Columns separate the crypto-only cost (envelope, encryption at rest, SHA-256),
a bare-TLS baseline with the same chunking, and the full upload/download
through the real server. **Why 5 repeats:** the median of 5 tolerates one
outlier run, and the script prints the coefficient of variation. If any CV for
files of 1 MiB or more exceeds 10%, it says so; rerun with `--repeats 10` on a
quiet machine and report the count you used.

---

## 6. Security design in brief

**Message envelope.** `version | direction(4) | seq(8) | timestamp_ms(8) | session_id(32) | op_len | op | ciphertext || tag`.
The nonce is `direction || seq`. The AAD is a domain label plus the whole
header, so changing any header byte breaks the tag. Each direction uses its own
key, derived from the session key with HKDF-SHA256, so reflected messages fail too.

**Receive pipeline (server).** Frame size checked before reading → GCM tag →
seq strictly increasing (replay) → timestamp within ±30 s → session re-checked
in the database (exists, not revoked or expired, user still active, current
role) → RBAC → only then is the payload parsed and the operation run. Three
integrity or replay failures revoke the session.

**Login.** Login messages travel inside TLS (no session key exists yet). The
server returns `session_id` and `session_key` once, then all traffic uses the
envelope; a plaintext frame after login closes the connection. Unknown
usernames are checked against a dummy hash, so their timing matches real
accounts.

**Files.** Uploads are written only from verified chunks, to a temp file that
becomes visible only after the size and SHA-256 match. At rest, each file has
its own HKDF-derived key and is encrypted in chunks. The chunk index and a
final-chunk flag are authenticated, so reordering or truncating chunks is
detected. Downloads are saved only after the client verifies the SHA-256.

**Audit log.** Only allowlisted fields are written, and secret-looking keys
are dropped even if passed in. Session IDs and usernames typed at failed
logins are replaced by HMAC pseudonyms. Each line is HMAC-chained to the
previous one, so an edited, deleted or reordered line is reported by line
number.

**Database.** Holds Argon2id hashes, SHA-256 of session IDs, keyed throttle
counters and file metadata. It never holds passwords, session IDs, session keys
or file contents.

---

## 7. Configuration (`.env`)

| Key | Default | Meaning |
|---|---|---|
| `SERVER_HOST`, `SERVER_PORT` | 127.0.0.1, 8443 | listen address |
| `TLS_SERVER_NAME`, `TLS_CA_FILE`, `TLS_CERT_FILE`, `TLS_KEY_FILE` | localhost, certs/… | TLS files; the client needs only the CA and name |
| `FILE_ENCRYPTION_KEY`, `AUDIT_HMAC_KEY` | (generated) | 32-byte hex keys; must differ |
| `SESSION_TTL_SECONDS` | 900 | absolute session lifetime |
| `MAX_CLOCK_SKEW_SECONDS` | 30 | allowed timestamp skew |
| `MAX_FAILED_ATTEMPTS`, `LOCKOUT_SECONDS`, `MAX_FAILED_ATTEMPTS_PER_IP` | 5, 60, 20 | brute-force protection |
| `ARGON2_TIME_COST`, `ARGON2_MEMORY_COST_KIB`, `ARGON2_PARALLELISM` | 3, 65536, 4 | RFC 9106 low-memory profile |
| `MAX_FRAME_BYTES`, `FILE_CHUNK_BYTES`, `MAX_UPLOAD_BYTES` | 1 MiB, 256 KiB, 100 MiB | size limits |

To run the server on another lab machine:
`python scripts/generate_certs.py --force --hostname lab-gw.local --ip 10.0.0.5`,
then set `SERVER_HOST` and `TLS_SERVER_NAME`, and copy `certs/ca.crt` to the
clients.

---

## 8. Known limitations (lab scope)

- **Sessions are bound to one TLS connection.** A dropped connection means
  logging in again. This keeps replay protection simple.
- **One acknowledgement per upload chunk.** Simple and robust, but it limits
  upload throughput (see the benchmark). A sliding window would be the next step.
- **Cutting lines off the end of the audit log** isn't detectable by the hash
  chain alone. Each `SERVER_STOP` record stores the last sequence number for
  comparison. Production use would ship the log to a separate machine.
- **Clocks must roughly agree** (±30 s) between client and server.
- Single server process with SQLite; no client certificates (mTLS); no key
  rotation for `FILE_ENCRYPTION_KEY`. All are fine at lab scale and named here
  as future work.

## 9. Troubleshooting

| Symptom | Fix |
|---|---|
| `Invalid configuration: FILE_ENCRYPTION_KEY is required` | Run `python scripts/generate_secrets.py --output .env` |
| `TLS file not found` | Run `python scripts/generate_certs.py` |
| `server certificate rejected` | The client's `TLS_SERVER_NAME` must match the certificate (`--hostname`) and it must use the same `certs/ca.crt` |
| `No active Admin exists` warning | Run `python server.py --init-admin` |
| Messages rejected as `stale_message` | Sync the clocks of client and server (NTP) |
| `Activate.ps1 cannot be loaded` (Windows) | `Set-ExecutionPolicy -Scope Process Bypass`, then activate again |
| Files unreadable after regenerating `.env` | `FILE_ENCRYPTION_KEY` changed. Delete `var/` and start fresh, or restore the old `.env` |
