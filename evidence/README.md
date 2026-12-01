# Evidence

Outputs produced on the evaluation machine (Windows 11, Python 3.13.17,
OpenSSL 3.5.9) on 30 November and 1 December 2026. Each row names the
requirements it supports; Appendix A of the final report has the full matrix.

| File | Produced by | Supports |
|---|---|---|
| `test_report.txt` | `1_setup_and_test.bat` (`pytest -v tests`): 35 passed | All T-xx tests, NFR-06 |
| `environment.txt` | `1_setup_and_test.bat` | NFR-08, ER-02 (versions of everything installed) |
| `wire_capture.bin` | `6_wire_evidence.bat` (`scripts/wire_tap.py relay`) | M-01: raw capture, TLS records only |
| `wire_report.txt` | `6_wire_evidence.bat` (`scripts/wire_tap.py analyze`) | M-01, SR-02, SR-10 (searched values are masked) |
| `audit_verify.txt` | `8_verify_audit_log.bat` (`audit.py verify`) | M-05, SR-11, DR-05 |
| `audit_tail.txt` | `8_verify_audit_log.bat` (`audit.py tail`) | FR-11, FR-12, DR-03 |
| `benchmark_results*` | `7_run_benchmark.bat`: 5 repeats | M-02 (first run) |
| `benchmark_r10_results*` | `7b_run_benchmark_10_repeats.bat`: 10 repeats | M-02, NFR-01 to NFR-04 (primary results) |
| `release_check.txt` | `10_make_release.bat` (`scripts/release_check.py`) | SR-10, DR-06 (no secrets in the release) |
| `screenshots/` | Taken by hand during the demo rehearsal | M-04 (see the demo script, section 9) |

Before submitting: no real passwords, keys, `.env` contents or personal data in
any file or screenshot (the demo passwords printed by `seed_demo.py` included).
`release_check.py` checks text and binary files; screenshots and video must be
checked by eye.
