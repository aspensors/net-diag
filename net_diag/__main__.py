"""Single entry point: GUI without arguments (or with --gui), otherwise the CLI."""

from __future__ import annotations

import sys


def _configure_windows_output() -> None:
    """Keep Russian help/errors readable when Windows redirects output to a pipe."""
    if sys.platform == "win32":
        for stream in (sys.stdout, sys.stderr):
            configure = getattr(stream, "reconfigure", None)
            if configure is not None:
                configure(encoding="utf-8", errors="replace")


def _dependency_error(package: str, mode: str) -> int:
    """Show an actionable startup error without exposing an import traceback."""
    if mode == "gui":
        hint = '  python -m pip install -r requirements.txt  (или: pip install ".[gui]")'
    else:
        hint = "  python -m pip install -r requirements-cli.txt  (или: pip install .)"
    print(
        f"Не найдена зависимость '{package}'. Установите зависимости для режима {mode.upper()}:\n"
        f"{hint}",
        file=sys.stderr,
    )
    return 1


def main() -> int:
    _configure_windows_output()
    if len(sys.argv) == 1 or "--gui" in sys.argv:
        try:
            from net_diag.gui.app import run_gui
        except ModuleNotFoundError as exc:
            return _dependency_error(exc.name or "customtkinter", "gui")
        run_gui()
        return 0
    # Keep CLI-only dependencies out of the GUI startup path.
    try:
        from net_diag.cli.app import build_parser, run_cli
    except ModuleNotFoundError as exc:
        return _dependency_error(exc.name or "rich", "cli")
    parser = build_parser()
    args = parser.parse_args()
    return run_cli(args)


if __name__ == "__main__":
    raise SystemExit(main())
