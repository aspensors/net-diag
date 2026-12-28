"""CLI runner, intentionally kept separate from core diagnostics."""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from net_diag.core.checker import NetworkChecker as CoreChecker
from net_diag.core.models import CheckReport, Outcome, ProbeOptions, StageResult
from net_diag.core.runner import DiagnosticRunner as NetworkChecker


def _literal(value: object) -> str:
    """Render external text literally, including terminal control characters."""
    safe = "".join(char if char.isprintable() else f"\\x{ord(char):02x}" for char in str(value))
    return escape(safe)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="net-diag", description="Диагностика DNS/TCP/TLS/HTTP-фильтрации")
    parser.add_argument("domains", nargs="*", help="Один или несколько доменов")
    parser.add_argument("--file", type=Path, help="Файл: по одному домену в строке (# — комментарий)")
    parser.add_argument("--timeout", type=float, default=7.0, help="Таймаут каждой сетевой пробы, секунд")
    parser.add_argument("--deadline", type=float, default=30.0,
                        help="Общий лимит на домен, включая DNS (по умолчанию 30 секунд)")
    parser.add_argument("--max-ips", type=int, default=4,
                        help="Максимум IP-адресов на домен (квота делится между system DNS и DoH)")
    doh_group = parser.add_mutually_exclusive_group()
    doh_group.add_argument("--doh", type=str, default=None, metavar="URL",
                           help="Использовать указанный HTTPS DoH-эндпоинт (application/dns-json)")
    doh_group.add_argument("--no-doh", action="store_true",
                           help="Отключить DoH-запросы (например, в изолированной сети)")
    parser.add_argument("--port-80", action="store_true", help="Дополнительно проверить TCP/80")
    parser.add_argument("--json", type=Path, metavar="PATH", help="Сохранить JSON-отчёт")
    parser.add_argument("--gui", action="store_true", help="Открыть графический интерфейс")
    return parser


def load_domains(values: list[str], filename: Path | None) -> list[str]:
    domains = list(values)
    if filename:
        try:
            domains.extend(line.strip() for line in filename.read_text(encoding="utf-8-sig").splitlines()
                           if line.strip() and not line.lstrip().startswith("#"))
        except (OSError, UnicodeError) as exc:
            raise ValueError(f"Не удалось прочитать {filename}: {exc}") from exc
    return list(dict.fromkeys(domains))


def run_cli(args: argparse.Namespace) -> int:
    console = Console()
    try:
        domains = load_domains(args.domains, args.file)
    except ValueError as exc:
        console.print(f"[red]Ошибка:[/] {_literal(exc)}")
        return 2
    if not domains:
        console.print("[yellow]Укажите домен или --file. Для графического режима используйте --gui.[/]")
        return 2
    if any(not math.isfinite(value) or value <= 0 for value in (args.timeout, args.deadline)):
        console.print("[red]Таймаут и дедлайн должны быть конечными числами больше нуля.[/]")
        return 2
    if args.max_ips < 1:
        console.print("[red]Параметр --max-ips должен быть целым числом не меньше 1.[/]")
        return 2
    doh_url: str | None = None
    if args.doh is not None:
        try:
            doh_url = CoreChecker._validate_doh_url(args.doh)
        except ValueError as exc:
            console.print(f"[red]Некорректный --doh:[/] {_literal(exc)}")
            return 2

    checker = NetworkChecker(
        ProbeOptions(
            timeout_seconds=args.timeout,
            test_port_80=args.port_80,
            max_ips=args.max_ips,
            deadline_seconds=args.deadline,
            enable_doh=not args.no_doh,
            doh_url=doh_url,
        )
    )
    reports: list[CheckReport] = []
    failures = 0
    for domain in domains:
        console.rule(f"[bold cyan]{_literal(domain)}")
        try:
            report = checker.check(domain, on_progress=lambda stage: _print_stage(console, stage))
            reports.append(report)
            if report.timed_out:
                failures += 1
            _print_report(console, report)
        except ValueError as exc:
            failures += 1
            console.print(f"[red]Некорректный домен:[/] {_literal(exc)}")
        except Exception as exc:  # defensive boundary: a CLI must not print a traceback for a probe failure
            failures += 1
            console.print(f"[red]Неожиданная ошибка диагностики {_literal(domain)}:[/] {_literal(str(exc)[:240] or type(exc).__name__)}")
    if args.json:
        try:
            args.json.write_text(json.dumps([item.as_dict() for item in reports], ensure_ascii=False, indent=2, default=str), encoding="utf-8")
            console.print(f"[green]JSON-отчёт сохранён:[/] {_literal(args.json)}")
        except OSError as exc:
            console.print(f"[red]Не удалось сохранить отчёт:[/] {_literal(exc)}")
            return 1
    return (1 if failures else 0) if reports else 2


def _print_stage(console: Console, stage: StageResult) -> None:
    styles = {Outcome.OK: "green", Outcome.WARNING: "yellow", Outcome.FAILED: "red", Outcome.SKIPPED: "dim"}
    duration = f" ({stage.elapsed_ms:.0f} ms)" if stage.elapsed_ms is not None else ""
    console.print(f"[{styles[stage.outcome]}]{stage.outcome.value.upper():7}[/] {_literal(stage.stage)}: {_literal(stage.summary)}{duration}")


def _ip_sort_key(value: str) -> tuple[int, str]:
    try:
        return (0 if ipaddress.ip_address(value).version == 4 else 1, value)
    except ValueError:
        return (2, value)


def _format_tls_cert(report: CheckReport) -> str:
    cert = report.tls_cert
    if cert is None:
        return "—"
    if cert.verified:
        details = [cert.issuer or "issuer —"]
        if cert.not_after:
            details.append(f"до {cert.not_after}")
        if cert.san:
            details.append(f"SAN: {len(cert.san)}{'+' if cert.san_truncated else ''}")
        return f"OK ({', '.join(details)})"
    return f"Ошибка ({cert.verify_error or 'TLS'})"


def _format_http(report: CheckReport) -> str:
    if report.http_status is None:
        return report.http_error or "—"
    parts = [str(report.http_status)]
    if report.http_via_ip:
        parts.append(f"(DoH IP {report.http_via_ip})")
    if report.http_cross_domain_redirect:
        parts.append(f"-> {report.http_redirect_location or 'другой хост'}")
    return " ".join(parts)


def _print_report(console: Console, report: CheckReport) -> None:
    table = Table(title="Сводка", show_header=True)
    table.add_column("Параметр", style="cyan")
    table.add_column("Значение")
    table.add_row("System DNS", _literal(", ".join(report.system_ips) or "—"))
    doh_stage = next((s for s in report.stages if s.stage == "DNS (DoH)"), None)
    if doh_stage and doh_stage.outcome is Outcome.SKIPPED:
        doh_text = "отключён"
    else:
        doh_ips = sorted({ip for ips in report.doh_ips.values() for ip in ips}, key=_ip_sort_key)
        doh_text = ", ".join(doh_ips) or "—"
    table.add_row("DoH", _literal(doh_text))
    table.add_row("TLS cert", _literal(_format_tls_cert(report)))
    table.add_row("HTTP", _literal(_format_http(report)))
    if report.verdict:
        table.add_row("Вердикт", f"[bold]{_literal(report.verdict.kind.value)}[/] ({_literal(report.verdict.confidence)})")
    console.print(table)
    if report.verdict:
        for recommendation in report.verdict.recommendations:
            console.print(f"  [dim]•[/] {_literal(recommendation)}")
