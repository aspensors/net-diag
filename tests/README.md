# Tests

Run `python -m unittest discover -s tests -v` from the project root after installing `requirements-cli.txt` (or `pip install .`).

The suite uses synthetic reports and mocked network probes. It does not contact DNS providers or target servers, and does not require a display or GUI dependencies.

Coverage includes verdict classification (including HTTP 451 and conservative DNS/SNI rules), per-source DNS quotas with IPv4 priority, TLS certificate inspection and truncation, verified DoH HTTPS fallback, cross-domain redirects, `--max-ips` / `--doh` / `--no-doh` validation, UTF-8 / non-UTF-8 `--file` handling, CLI literal rendering, mode-specific dependency hints, GUI batch summary / stop-event callbacks, and real spawned deadline workers.
