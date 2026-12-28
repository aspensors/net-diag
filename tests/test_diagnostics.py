import contextlib
import io
import json
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import httpx

from main import _configure_windows_output, _dependency_error
from net_diag.cli.app import build_parser, load_domains, run_cli
from net_diag.core.analyzer import build_verdict
from net_diag.core.checker import NetworkChecker
from net_diag.core.models import (
    CheckReport,
    Outcome,
    ProbeOptions,
    StageResult,
    TcpAttempt,
    TlsAttempt,
    TlsCertificateInfo,
    VerdictKind,
)


def tcp(ip="1.1.1.1", port=443, ok=False, error="timeout"):
    return TcpAttempt(ip, port, Outcome.OK if ok else Outcome.FAILED, 1, None if ok else error)


def tls(ip="1.1.1.1", ok=False, sni="example.com"):
    return TlsAttempt(ip, sni, Outcome.OK if ok else Outcome.FAILED, 1)


class VerdictTests(unittest.TestCase):
    def test_empty_report_is_inconclusive(self):
        self.assertEqual(build_verdict(CheckReport("example.com")).kind, VerdictKind.INCONCLUSIVE)

    def test_port_80_only_cannot_imply_port_443_drop(self):
        report = CheckReport("example.com", tcp=[tcp(port=80)])
        self.assertEqual(build_verdict(report).kind, VerdictKind.INCONCLUSIVE)

    def test_all_443_timeouts_support_tcp_failure(self):
        report = CheckReport("example.com", tcp=[tcp(), tcp("8.8.8.8", error="reset")])
        self.assertEqual(build_verdict(report).kind, VerdictKind.TCP_DROP)

    def test_unknown_socket_error_does_not_imply_drop(self):
        self.assertEqual(build_verdict(CheckReport("example.com", tcp=[tcp(error="socket")])).kind,
                         VerdictKind.INCONCLUSIVE)

    def test_http_response_outweighs_failed_tcp_sample(self):
        report = CheckReport("example.com", tcp=[tcp()], http_status=200)
        self.assertEqual(build_verdict(report).kind, VerdictKind.CLEAN)

    def test_unprobed_system_address_cannot_imply_dns_poisoning(self):
        report = CheckReport("example.com", system_ips=["1.1.1.1"], doh_ips={"test": ["8.8.8.8"]},
                             tls_with_sni=[tls("8.8.8.8", ok=True)])
        verdict = build_verdict(report)
        self.assertEqual(verdict.kind, VerdictKind.CLEAN)
        self.assertIn("0/1", verdict.summary)

    def test_one_unprobed_system_address_keeps_dns_finding_unconfirmed(self):
        report = CheckReport("example.com", system_ips=["1.1.1.1", "9.9.9.9"],
                             doh_ips={"test": ["8.8.8.8"]},
                             tls_with_sni=[tls(), tls("8.8.8.8", ok=True)])
        verdict = build_verdict(report)
        self.assertEqual(verdict.kind, VerdictKind.CLEAN)
        self.assertIn("1/2", verdict.summary)

    def test_dns_discrepancy_with_all_local_tls_failures(self):
        report = CheckReport("example.com", system_ips=["1.1.1.1"], doh_ips={"test": ["8.8.8.8"]},
                             tls_with_sni=[tls(), tls("8.8.8.8", ok=True)])
        self.assertEqual(build_verdict(report).kind, VerdictKind.DNS_POISONING)

    def test_private_dns_address_with_working_tls_is_not_poisoning(self):
        report = CheckReport("example.com", system_ips=["192.168.1.1"], doh_ips={"test": ["8.8.8.8"]},
                             tls_with_sni=[tls("192.168.1.1", ok=True), tls("8.8.8.8", ok=True)])
        self.assertEqual(build_verdict(report).kind, VerdictKind.CLEAN)

    def test_different_dns_answers_alone_are_not_poisoning(self):
        report = CheckReport("example.com", system_ips=["1.1.1.1"], doh_ips={"test": ["8.8.8.8"]})
        self.assertEqual(build_verdict(report).kind, VerdictKind.INCONCLUSIVE)

    def test_sni_control_must_use_same_address(self):
        report = CheckReport("example.com", tcp=[tcp(ok=True)], tls_with_sni=[tls()],
                             tls_without_sni=[tls("8.8.8.8", ok=True, sni=None)])
        self.assertEqual(build_verdict(report).kind, VerdictKind.INCONCLUSIVE)

    def test_paired_sni_failure_is_reported(self):
        report = CheckReport("example.com", tcp=[tcp(ok=True)], tls_with_sni=[tls()],
                             tls_without_sni=[tls(ok=True, sni=None)])
        self.assertEqual(build_verdict(report).kind, VerdictKind.DPI_SNI)

    def test_successful_http_outweighs_sni_failure(self):
        report = CheckReport("example.com", tcp=[tcp(ok=True)], tls_with_sni=[tls()],
                             tls_without_sni=[tls(ok=True, sni=None)], http_status=200)
        self.assertEqual(build_verdict(report).kind, VerdictKind.CLEAN)

    def test_http_interception_marker_keeps_review_finding(self):
        report = CheckReport("example.com", http_status=302, http_suspected_hijack=True)
        self.assertEqual(build_verdict(report).kind, VerdictKind.HTTP_HIJACK)

    def test_http_451_is_not_clean_even_when_tls_succeeds(self):
        report = CheckReport("example.com", tls_with_sni=[tls(ok=True)], http_status=451)
        verdict = build_verdict(report)
        self.assertEqual(verdict.kind, VerdictKind.HTTP_451)
        self.assertIn("не определяет источник", verdict.summary)

    def test_cross_domain_redirect_is_noted_without_hijack_verdict(self):
        report = CheckReport("example.com", http_status=302, http_cross_domain_redirect=True,
                             http_redirect_location="https://www.example.com/")
        verdict = build_verdict(report)
        self.assertEqual(verdict.kind, VerdictKind.CLEAN)
        self.assertIn("другой хост", verdict.summary)

    def test_tls_success_does_not_claim_all_stages_passed(self):
        verdict = build_verdict(CheckReport("example.com", tls_with_sni=[tls(ok=True)]))
        self.assertEqual(verdict.kind, VerdictKind.CLEAN)
        self.assertEqual(verdict.confidence, "medium")
        self.assertIn("не подтверждает", verdict.summary)


class CheckerTests(unittest.TestCase):
    def test_no_dns_results_skip_transport_without_network(self):
        checker = NetworkChecker()
        with patch.object(checker, "_resolve_system", return_value=[]), \
             patch.object(checker, "_resolve_doh", side_effect=ValueError("fixture")), \
             patch("socket.create_connection", side_effect=AssertionError("Network forbidden")):
            report = checker.check("example.com")
        self.assertEqual(report.verdict.kind, VerdictKind.INCONCLUSIVE)
        self.assertEqual([s.outcome for s in report.stages if s.stage in {"TCP", "TLS/SNI", "HTTP"}],
                         [Outcome.SKIPPED] * 3)
        json.dumps(report.as_dict())

    def test_candidates_deduplicated_and_bounded(self):
        checker = NetworkChecker(ProbeOptions(max_ips=2))
        with patch.object(checker, "_resolve_system", return_value=["1.1.1.1", "8.8.8.8"]), \
             patch.object(checker, "_resolve_doh", return_value=["1.1.1.1", "9.9.9.9"]), \
             patch.object(checker, "_check_tcp") as transport, \
             patch.object(checker, "_check_tls"), \
             patch.object(checker, "_check_tls_cert"), \
             patch.object(checker, "_check_http"):
            checker.check("example.com")
        self.assertEqual(transport.call_args.args[0], ["1.1.1.1", "9.9.9.9"])

    def test_candidates_split_quota_and_prefer_ipv4(self):
        result = NetworkChecker._select_candidates(
            system_ips=["2001:db8::1", "2001:db8::2", "192.0.2.1", "192.0.2.2", "192.0.2.3"],
            doh_ips=["2001:db8::9", "198.51.100.1"],
            max_ips=4,
        )
        self.assertEqual(result, ["192.0.2.1", "192.0.2.2", "198.51.100.1", "2001:db8::9"])

    def test_candidates_backfill_when_one_source_is_short(self):
        result = NetworkChecker._select_candidates(
            system_ips=["192.0.2.1", "192.0.2.2", "192.0.2.3"],
            doh_ips=["198.51.100.1"],
            max_ips=4,
        )
        self.assertEqual(result, ["192.0.2.1", "192.0.2.2", "198.51.100.1", "192.0.2.3"])

    def test_no_doh_skips_doh_and_comparison(self):
        checker = NetworkChecker(ProbeOptions(enable_doh=False))
        with patch.object(checker, "_resolve_system", return_value=["192.0.2.1"]), \
             patch.object(checker, "_resolve_doh", side_effect=AssertionError("DoH forbidden")), \
             patch.object(checker, "_check_tcp"), \
             patch.object(checker, "_check_tls"), \
             patch.object(checker, "_check_tls_cert"), \
             patch.object(checker, "_check_http"):
            report = checker.check("example.com")
        doh_stage = next(s for s in report.stages if s.stage == "DNS (DoH)")
        cmp_stage = next(s for s in report.stages if s.stage == "DNS comparison")
        self.assertEqual(doh_stage.outcome, Outcome.SKIPPED)
        self.assertEqual(cmp_stage.outcome, Outcome.SKIPPED)

    def test_custom_doh_endpoint_overrides_defaults(self):
        checker = NetworkChecker(ProbeOptions(doh_url="https://resolver.example/dns-query"))
        with patch.object(checker, "_resolve_system", return_value=[]), \
             patch.object(checker, "_resolve_doh", return_value=["198.51.100.1"]) as doh, \
             patch.object(checker, "_check_tcp"), \
             patch.object(checker, "_check_tls"), \
             patch.object(checker, "_check_tls_cert"), \
             patch.object(checker, "_check_http"):
            report = checker.check("example.com")
        doh.assert_called_once_with("https://resolver.example/dns-query", "example.com")
        self.assertEqual(report.doh_ips, {"custom": ["198.51.100.1"]})

    def test_invalid_doh_urls_rejected(self):
        bad_urls = (
            "http://dns.google/resolve",
            "https://localhost/dns-query",
            "https://sub.localhost/dns-query",
            "https://127.0.0.1/dns-query",
            "https://[::1]/dns-query",
            "https://169.254.169.254/dns-query",
            "https://10.0.0.1/dns-query",
            "https://192.168.1.1/dns-query",
            "https://user:pass@dns.google/resolve",
            "https://dns.google/resolve#frag",
            "https://dns.google:99999/resolve",
            "",
        )
        for bad_url in bad_urls:
            with self.subTest(url=bad_url), self.assertRaises(ValueError):
                NetworkChecker._validate_doh_url(bad_url)

    def test_tls_cert_checked_once_on_first_reachable_ip(self):
        checker = NetworkChecker()
        report = CheckReport("example.com", tcp=[tcp("192.0.2.1", ok=True), tcp("192.0.2.2", ok=True)])
        cert_info = TlsCertificateInfo(
            address="192.0.2.1", sni="example.com", verified=True,
            issuer="CN=Example CA, O=Example", san=["example.com"], not_after="Jan 01 00:00:00 2030 GMT",
        )
        events: list[StageResult] = []
        with patch.object(checker, "_fetch_tls_cert", return_value=cert_info) as fetch:
            checker._check_tls_cert("example.com", report, events.append)
        fetch.assert_called_once_with("192.0.2.1", "example.com")
        self.assertEqual(report.tls_cert, cert_info)
        self.assertEqual(events[0].outcome, Outcome.OK)

    def test_tls_cert_san_truncation_and_verification_error(self):
        raw_san = tuple(("DNS", f"host{i}.example") for i in range(20))
        entries, truncated = NetworkChecker._extract_san(raw_san)
        self.assertEqual(len(entries), 16)
        self.assertTrue(truncated)

        checker = NetworkChecker()
        with patch("net_diag.core.checker.socket.create_connection") as conn, \
             patch("net_diag.core.checker.ssl.create_default_context") as ctx_factory:
            raw_sock = MagicMock()
            conn.return_value.__enter__.return_value = raw_sock
            ctx_factory.return_value.wrap_socket.side_effect = ssl.SSLCertVerificationError("certificate expired")
            info = checker._fetch_tls_cert("192.0.2.1", "example.com")
        self.assertFalse(info.verified)
        self.assertIn("certificate expired", info.verify_error)

    def test_http_451_stage_is_warning_and_redirect_is_recorded(self):
        checker = NetworkChecker()
        report = CheckReport("example.com", system_ips=["192.0.2.1"])
        events: list[StageResult] = []
        req = httpx.Request("HEAD", "https://example.com/")
        with patch("net_diag.core.checker.httpx.Client") as client:
            client.return_value.__enter__.return_value.head.return_value = httpx.Response(451, request=req)
            checker._check_http("example.com", report, events.append)
        self.assertEqual(events[0].outcome, Outcome.WARNING)
        self.assertEqual(report.http_status, 451)

        report2 = CheckReport("example.com", system_ips=["192.0.2.1"])
        events2: list[StageResult] = []
        with patch("net_diag.core.checker.httpx.Client") as client:
            client.return_value.__enter__.return_value.head.return_value = httpx.Response(
                302, headers={"Location": "https://www.example.com/login"}, request=req
            )
            checker._check_http("example.com", report2, events2.append)
        self.assertTrue(report2.http_cross_domain_redirect)
        self.assertFalse(report2.http_suspected_hijack)
        self.assertEqual(events2[0].outcome, Outcome.OK)
        self.assertEqual(events2[0].details["redirect_host"], "www.example.com")

    def test_http_falls_back_to_verified_doh_ip_when_system_dns_empty(self):
        checker = NetworkChecker()
        report = CheckReport("example.com", system_ips=[], tcp=[tcp("198.51.100.1", ok=True)])
        events: list[StageResult] = []
        with patch("net_diag.core.checker.httpx.Client", side_effect=AssertionError("httpx system DNS forbidden")), \
             patch.object(checker, "_raw_https_request", side_effect=[(405, {}), (200, {"server": "nginx"})]) as raw_req:
            checker._check_http("example.com", report, events.append, doh_candidates=["198.51.100.1"])
        self.assertEqual(raw_req.call_count, 2)
        self.assertEqual(raw_req.call_args_list[0].args[:3], ("198.51.100.1", "example.com", "HEAD"))
        self.assertEqual(raw_req.call_args_list[1].args[:3], ("198.51.100.1", "example.com", "GET"))
        self.assertEqual(report.http_status, 200)
        self.assertEqual(report.http_via_ip, "198.51.100.1")
        self.assertEqual(events[0].details["source"], "doh_fallback")

    def test_parse_http_head_and_reject_invalid_status(self):
        status, headers = NetworkChecker._parse_http_head(
            b"HTTP/1.1 302 Found\r\nLocation: https://auth.example.com/\r\nServer: nginx\r\n\r\nignored body"
        )
        self.assertEqual(status, 302)
        self.assertEqual(headers["location"], "https://auth.example.com/")
        for bad in (b"", b"NOTHTTP\r\n\r\n", b"HTTP/1.1 999 Odd\r\n\r\n"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                NetworkChecker._parse_http_head(bad)

    def test_domain_url_and_idn_normalisation(self):
        self.assertEqual(NetworkChecker._normalise_domain(" HTTPS://Example.COM/path "), "example.com")
        self.assertEqual(NetworkChecker._normalise_domain("пример.рф"), "xn--e1afmkfd.xn--p1ai")


class CliTests(unittest.TestCase):
    def test_windows_redirected_help_uses_utf8(self):
        buffer = io.BytesIO()
        stream = io.TextIOWrapper(buffer, encoding="cp1252")
        with patch("sys.platform", "win32"), patch("sys.stdout", stream):
            _configure_windows_output()
            build_parser().print_help()
            stream.flush()
        self.assertIn("Диагностика", buffer.getvalue().decode("utf-8"))

    def test_dependency_error_hints_match_mode(self):
        cli_err = io.StringIO()
        with contextlib.redirect_stderr(cli_err):
            self.assertEqual(_dependency_error("rich", "cli"), 1)
        self.assertIn("requirements-cli.txt", cli_err.getvalue())

        gui_err = io.StringIO()
        with contextlib.redirect_stderr(gui_err):
            self.assertEqual(_dependency_error("customtkinter", "gui"), 1)
        self.assertIn("requirements.txt", gui_err.getvalue())

    def test_domain_file_comments_bom_and_duplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "domains.txt"
            path.write_text("# comment\nexample.com\n\nexample.org\n", encoding="utf-8-sig")
            self.assertEqual(load_domains(["example.com"], path), ["example.com", "example.org"])

    def test_non_utf8_domain_file_returns_exit_2_without_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in (("latin.txt", b"\xff\xfe"), ("utf16.txt", "example.com\n".encode("utf-16"))):
                path = Path(tmp) / name
                path.write_bytes(content)
                with self.subTest(name=name), patch("net_diag.cli.app.NetworkChecker") as checker, \
                     contextlib.redirect_stdout(io.StringIO()) as out:
                    args = build_parser().parse_args(["--file", str(path)])
                    self.assertEqual(run_cli(args), 2)
                    checker.assert_not_called()
                    self.assertIn("Ошибка:", out.getvalue())

    def test_missing_domain_file_is_actionable(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                load_domains([], Path(tmp) / "missing.txt")

    def test_nonfinite_or_nonpositive_timeouts_rejected_before_probes(self):
        for timeout in ("nan", "inf", "0", "-1"):
            with self.subTest(timeout=timeout), patch("net_diag.cli.app.NetworkChecker") as checker, \
                 contextlib.redirect_stdout(io.StringIO()):
                args = build_parser().parse_args(["example.com", "--timeout", timeout])
                self.assertEqual(run_cli(args), 2)
                checker.assert_not_called()

    def test_cli_max_ips_doh_and_no_doh_options(self):
        with patch("net_diag.cli.app.NetworkChecker") as factory, contextlib.redirect_stdout(io.StringIO()):
            factory.return_value.check.return_value = CheckReport("example.com")
            self.assertEqual(run_cli(build_parser().parse_args(["example.com", "--max-ips", "6", "--no-doh"])), 0)
            opts = factory.call_args.args[0]
            self.assertEqual(opts.max_ips, 6)
            self.assertFalse(opts.enable_doh)

        with patch("net_diag.cli.app.NetworkChecker") as factory, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run_cli(build_parser().parse_args(["example.com", "--max-ips", "0"])), 2)
            self.assertEqual(run_cli(build_parser().parse_args(["example.com", "--doh", "http://bad.example/dns"])), 2)
            factory.assert_not_called()

        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            build_parser().parse_args(["example.com", "--doh", "https://dns.google/resolve", "--no-doh"])

    def test_partial_domain_failure_has_nonzero_exit_and_keeps_json(self):
        with tempfile.TemporaryDirectory() as tmp, patch("net_diag.cli.app.NetworkChecker") as factory, \
             contextlib.redirect_stdout(io.StringIO()):
            factory.return_value.check.side_effect = [CheckReport("example.com"), ValueError("bad domain")]
            output = Path(tmp) / "report.json"
            args = build_parser().parse_args(["example.com", "bad/domain", "--json", str(output)])
            self.assertEqual(run_cli(args), 1)
            self.assertEqual(json.loads(output.read_text())[0]["domain"], "example.com")

    def test_successful_cli_export(self):
        with tempfile.TemporaryDirectory() as tmp, patch("net_diag.cli.app.NetworkChecker") as factory, \
             contextlib.redirect_stdout(io.StringIO()):
            factory.return_value.check.return_value = CheckReport("example.com")
            output = Path(tmp) / "report.json"
            self.assertEqual(run_cli(build_parser().parse_args(["example.com", "--json", str(output)])), 0)
            self.assertEqual(len(json.loads(output.read_text())), 1)


if __name__ == "__main__":
    unittest.main()
