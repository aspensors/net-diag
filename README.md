# net-diag

[![tests](https://github.com/aspensors/net-diag/actions/workflows/tests.yml/badge.svg)](https://github.com/aspensors/net-diag/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Evidence-based DNS, TCP, TLS/SNI and HTTPS network diagnostics for Python 3.10+.

**Status: 0.2.0 prototype.** Automated checks use offline fixtures and stalled local subprocesses; real network conditions and desktop GUI behavior require separate manual verification. [Русское руководство](docs/GUIDE_RU.md).

`net-diag` observes where domain access breaks without modifying network settings or attempting to bypass restrictions. It outputs structured terminal summaries, JSON reports and explicit coverage limits for users, service owners or network administrators.

## Pipeline

```text
domain
  ├─ System DNS (socket.getaddrinfo) ─┐
  ├─ Cloudflare DoH + Google DoH ─────┼─ compare IP sets (or --doh / --no-doh)
  ├─ TCP connect :443 (optional :80) ─┼─ RTT / reset / timeout / unreachable
  ├─ TLS ClientHello (SNI vs no-SNI) ─┼─ transport-level comparison (CERT_NONE)
  ├─ TLS cert check (first :443 IP) ──┼─ verified issuer / SAN / expiry / error
  └─ HTTPS HEAD/GET ──────────────────┴─ status / Location / Server / DoH fallback
                                            ↓
                                    verdict + recommendations
```

- Isolated core in `net_diag/core/` (standard library + `httpx`, no GUI/Rich dependencies).
- Rich CLI with live stage output, literal rendering of external strings and JSON export.
- Optional dark CustomTkinter GUI (`[gui]` extra): batch input, `Enter` to start, `Stop` button, truthful batch summary and JSON export.
- Per-source DNS candidate quotas (`max_ips` split between system DNS and DoH, preferring IPv4 inside each quota).
- Verified DoH IP HTTPS fallback (`socket` + `ssl.create_default_context()`, full cert verification) when system DNS returns no addresses.
- Process-enforced per-domain deadline (`spawn`) so hanging OS DNS calls and HTTP reads can be terminated cleanly while preserving completed-stage snapshots.

## Installation

### CLI with pipx or pip

```bash
pipx install git+https://github.com/aspensors/net-diag.git
net-diag --help
```

Or in a virtual environment from a local clone:

```bash
git clone https://github.com/aspensors/net-diag.git
cd net-diag
python -m venv .venv
source .venv/bin/activate
python -m pip install .
net-diag --help
```

For development without installing the package, run `python -m pip install -r requirements-cli.txt` and `python main.py --help` (or `python -m net_diag --help`).

### Optional GUI

Install the OS Tk package first if needed (for example, `sudo pacman -S --needed tk` on Arch Linux), then install the `[gui]` extra:

```bash
python -m pip install ".[gui]"
net-diag --gui
```

On Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install ".[gui]"
.venv\Scripts\net-diag.exe --gui
```

Running `net-diag` with no arguments opens the GUI. Servers and headless environments only need the default CLI installation.

## Usage

```bash
# Single domain
net-diag example.com

# Multiple domains with custom timeout, deadline, IP limit and JSON output
net-diag example.com example.org --timeout 10 --deadline 30 --max-ips 6 --json report.json

# Domains from file (one per line, # comments; UTF-8 / UTF-8-BOM)
net-diag --file domains.txt --port-80

# Custom HTTPS DoH endpoint (application/dns-json) or disable DoH completely
net-diag example.com --doh https://dns.google/resolve
net-diag example.com --no-doh

# Force GUI (also works via python main.py --gui)
net-diag --gui
```

Input accepts domain names (including IDN) or URLs (hostname extracted). Malformed hostnames, control characters and overlong IDNA-expanded names are rejected before any network calls. Custom `--doh` endpoints must use `https://` without credentials, fragments, `localhost`, or private/loopback/link-local IP literals.

### CLI options

| Flag | Default | Description |
| --- | --- | --- |
| `--file PATH` | — | File with one domain per line (`#` comments; UTF-8 / UTF-8-BOM) |
| `--timeout SEC` | `7.0` | Timeout per individual network probe |
| `--deadline SEC` | `30.0` | Total wall-clock limit per domain (including OS DNS) |
| `--max-ips N` | `4` | Max candidate IPs per domain (split between system DNS and DoH, IPv4 first) |
| `--doh URL` | Cloudflare + Google | Use a single custom HTTPS DoH endpoint (`application/dns-json`) |
| `--no-doh` | off | Skip DoH queries and DNS comparison (mutually exclusive with `--doh`) |
| `--port-80` | off | Additionally probe TCP/80 |
| `--json PATH` | — | Write full (and timed-out partial) reports as JSON |
| `--gui` | off | Launch the CustomTkinter GUI |

## Screenshots

Captured from live `example.com` runs (Rich CLI and dark CustomTkinter GUI on Windows):

![net-diag CLI output on example.com](docs/cli-example.svg)

![net-diag dark GUI on example.com](docs/gui-example.png)

## Verdict matrix

| Verdict | Observed condition | Notes |
| --- | --- | --- |
| `DNS Poisoning Detected` | Disjoint system DNS and DoH answers, failed TLS on **all** system IPs, and working TLS on a DoH IP | Route discrepancy heuristic, not proof of spoofing; untested system IPs keep this conservative |
| `HTTP Hijack / Redirect Block` | Redirect `Location` or `Server` contains blockpage/captive/interception markers | Review headers and certificate from another network |
| `HTTP 451: Unavailable For Legal Reasons` | HTTP `451` response (checked before reachability even when TLS succeeds) | Neutral finding: service, CDN or network operator may return `451` |
| `IP Blacklist / TCP Drop` | TCP/443 attempts exist, all ended in timeout/reset/unreachable, no TLS/HTTP success | Check routing, firewall and ACLs |
| `DPI SNI Block` | TCP/443 works, all SNI TLS probes failed, paired no-SNI control succeeded on the **same IP**, no HTTP response | Observation is compatible with multiple causes, not proof of DPI |
| `OK: Clean` | At least one TLS/SNI probe or HTTP response succeeded without interception markers or `451` | Does not prove all stages passed; cross-domain redirects are noted separately |
| `Inconclusive` | Insufficient evidence or deadline expired (`timed_out: true`) | Retry later or from another network |

Cross-domain redirects (for example, `example.com` redirecting to `www.example.com`) are recorded as `http_cross_domain_redirect` and shown in the HTTP stage/summary without raising `HTTP Hijack / Redirect Block`.

TLS certificate inspection runs **once** on the first TCP/443-reachable IP using `ssl.create_default_context()`. It records `verified`, `issuer`, `not_after`, `san` (capped at 16 entries, 128 chars each) and `verify_error`. The separate `CERT_NONE` SNI probes only isolate transport/SNI behavior.

## Exit codes and deadlines

- `0`: Reports built for all domains without hitting a deadline.
- `1`: At least one domain timed out, failed unexpectedly/with invalid hostname, or JSON export failed. Completed reports are still written to `--json`.
- `2`: Invalid CLI arguments/options, unreadable or non-UTF-8 `--file`, or zero reports produced.

Each domain runs inside a disposable `spawn` subprocess. On deadline expiry, the worker is terminated, completed stages are kept, `"timed_out": true` is set and verdict becomes `Inconclusive`. For library use, call `net_diag.core.runner.DiagnosticRunner(ProbeOptions(...)).check(domain)` behind `if __name__ == "__main__":`.

## Explicit non-goals

- No circumvention, proxy/VPN modules or automatic DNS modification.
- No background monitoring, alerts or schedulers.
- No web UI, WHOIS/GeoIP lookups or HTML body parsing.

## Development and tests

```bash
python -m pip install -r requirements-cli.txt
python -m unittest discover -s tests -v
```

Tests run fully offline with mocked probes and real spawned subprocesses for deadline cleanup. GitHub Actions runs tests plus an installation smoke test (`pip install --no-deps .` and `net-diag --help`) on Python 3.10–3.14 (Ubuntu) and Python 3.12 (Windows).

## License

[MIT](LICENSE). See [CHANGELOG.md](CHANGELOG.md) for release notes.
