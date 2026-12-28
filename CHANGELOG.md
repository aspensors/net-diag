# Changes

## 0.2.0

### Packaging and documentation
- Move source modules into the `net_diag` package (`net_diag/core`, `net_diag/cli`, `net_diag/gui`, `net_diag/__main__.py`) to prevent top-level `site-packages` collisions. Keep `main.py` as a thin compatibility wrapper.
- Add `pyproject.toml` with the `net-diag` console script entry point and optional `[gui]` extra (`customtkinter`).
- Replace the Russian root `README.md` with an English README and add `docs/GUIDE_RU.md`, matching the repository family layout.
- Update CI to smoke-test `pip install --no-deps .`, `net-diag --help`, `python -m net_diag --help`, and `python main.py --help`.

### Fixes
- Split DNS candidate selection quotas separately between `system_ips` and DoH addresses, ordering IPv4 before IPv6 inside each quota and backfilling unused slots.
- Report HTTP `451` as `HTTP 451: Unavailable For Legal Reasons` (checked before `application_reachable`) with `Outcome.WARNING` and neutral wording.
- Catch `UnicodeError` alongside `OSError` in CLI `--file` loading (and accept `utf-8-sig`) so non-UTF-8 files exit with code `2` instead of a traceback.
- Point missing CLI dependency errors to `requirements-cli.txt` / `pip install .` instead of the full GUI `requirements.txt`.
- Add a verified stdlib HTTPS fallback (`socket` + `ssl.create_default_context()`) against DoH IPs when system DNS returns no addresses.
- Stop overwriting prior batch verdicts in the GUI header; summarize all domains (`OK: N · Проблем: M`).

### Improvements
- Inspect the TLS certificate once on the first TCP/443-reachable IP (`verified`, `issuer`, bounded `san`, `not_after`, `verify_error`) without modifying the `CERT_NONE` SNI-control probes.
- Record cross-domain HTTP redirects (`http_redirect_location`, `http_cross_domain_redirect`) as factual stage/summary details without raising `HTTP_HIJACK`.
- Report tested system IP coverage (`system_ips_tested` / `system_ips_total`) in stage details and DNS-disagreement summaries.
- CLI: add `--max-ips`, `--doh` (HTTPS-only with URL/private-IP validation, `follow_redirects=False`), and `--no-doh`.
- GUI: bind `Enter` to start, add a `Stop` button (`threading.Event` checked between domains), and show a batch verdict summary.
- Update `ProbeOptions.user_agent` default to `net-diag/0.2.0 (+diagnostic)`.

## 0.1.0 (unreleased baseline)

- Add a 30-second per-domain deadline shared by CLI and GUI; CLI can override it with `--deadline`.
- Run network probes in a disposable spawned process so blocking OS DNS calls and HTTP reads can be stopped.
- Preserve completed-stage snapshots on timeout, mark JSON with `timed_out=true`, force an `Inconclusive` verdict and exit CLI with code 1.
- Require actual TCP/443 attempts before reporting TCP drop; require failed TLS observations for every system-resolved address before classifying a DNS/TLS discrepancy; compare SNI and no-SNI controls on the same IP.
- Reject NaN/infinite timeouts, malformed DNS hostnames (length checked after IDNA), and invalid DoH shapes; isolate DoH provider errors.
- Render external CLI text literally; configure UTF-8 output on Windows.
- Show a GUI error for non-UTF-8 domain files instead of raising an unhandled callback exception.
- Separate CLI dependencies from optional GUI dependencies; add MIT license and offline unit test suite.
