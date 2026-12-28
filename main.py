"""Compatibility wrapper delegating to net_diag.__main__."""

from __future__ import annotations

from net_diag.__main__ import _configure_windows_output, _dependency_error, main

__all__ = ["_configure_windows_output", "_dependency_error", "main"]

if __name__ == "__main__":
    raise SystemExit(main())
