"""Synchronous, UI-agnostic network probes with bounded timeouts and safe failures."""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import time
from collections.abc import Callable
from urllib.parse import urlparse

import httpx

from .analyzer import build_verdict, system_ip_coverage
from .models import (
    CheckReport,
    Outcome,
    ProbeOptions,
    StageResult,
    TcpAttempt,
    TlsAttempt,
    TlsCertificateInfo,
)

ProgressCallback = Callable[[StageResult], None]

_REDIRECT_CODES = {301, 302, 303, 307, 308}
_HIJACK_MARKERS = ("blocked", "blockpage", "warning", "captive", "intercept", "operator")
_MAX_SAN_ENTRIES = 16
_MAX_SAN_LENGTH = 128
_MAX_HTTP_HEADER_BYTES = 65536
_MAX_HTTP_HEADER_LINES = 200


class NetworkChecker:
    """Low-level probe engine; use DiagnosticRunner for a process-enforced deadline."""

    DOH_ENDPOINTS = {
        "cloudflare": "https://cloudflare-dns.com/dns-query",
        "google": "https://dns.google/resolve",
    }

    def __init__(self, options: ProbeOptions | None = None) -> None:
        self.options = options or ProbeOptions()

    def check(self, domain: str, on_progress: ProgressCallback | None = None,
              on_snapshot: Callable[[CheckReport], None] | None = None) -> CheckReport:
        self._validate_options(self.options)
        domain = self._normalise_domain(domain)
        report = CheckReport(domain=domain)

        def emit(result: StageResult) -> None:
            report.stages.append(result)
            if on_snapshot:
                on_snapshot(report)
            if on_progress:
                on_progress(result)

        started = time.perf_counter()
        report.system_ips = self._resolve_system(domain)
        emit(StageResult("DNS (system)", Outcome.OK if report.system_ips else Outcome.FAILED,
                         ", ".join(report.system_ips) if report.system_ips else "Системный резолвер не вернул A/AAAA записи.",
                         {"addresses": report.system_ips}, self._elapsed(started)))

        doh_values: list[str] = []
        if not self.options.enable_doh:
            emit(StageResult("DNS (DoH)", Outcome.SKIPPED, "DoH отключён параметром --no-doh.",
                             {"providers": {}, "errors": {}}))
        else:
            started = time.perf_counter()
            endpoints = (
                {"custom": self._validate_doh_url(self.options.doh_url)}
                if self.options.doh_url is not None
                else self.DOH_ENDPOINTS
            )
            doh_errors: dict[str, str] = {}
            for provider, endpoint in endpoints.items():
                try:
                    report.doh_ips[provider] = self._resolve_doh(endpoint, domain)
                except (httpx.HTTPError, ValueError) as exc:
                    report.doh_ips[provider] = []
                    doh_errors[provider] = self._safe_error(exc)
            doh_values = sorted(
                {ip for values in report.doh_ips.values() for ip in values},
                key=lambda ip: (0 if self._ip_version(ip) == 4 else 1, ip),
            )
            emit(StageResult("DNS (DoH)", Outcome.OK if doh_values else Outcome.WARNING,
                             ", ".join(doh_values) if doh_values else "DoH-ответ недоступен; сравнение DNS ограничено.",
                             {"providers": report.doh_ips, "errors": doh_errors}, self._elapsed(started)))

        self._compare_dns(report, emit)

        candidates = self._select_candidates(report.system_ips, doh_values, self.options.max_ips)
        if not candidates:
            emit(StageResult("TCP", Outcome.SKIPPED, "Нет IP-адресов для TCP-пробы."))
            emit(StageResult("TLS/SNI", Outcome.SKIPPED, "Нет IP-адресов для TLS-пробы."))
            emit(StageResult("TLS cert", Outcome.SKIPPED, "Нет IP-адресов для проверки сертификата."))
            emit(StageResult("HTTP", Outcome.SKIPPED, "Нет IP-адресов для HTTP-пробы."))
        else:
            self._check_tcp(candidates, report, emit)
            self._check_tls(candidates, domain, report, emit)
            self._check_tls_cert(domain, report, emit)
            self._check_http(domain, report, emit, doh_candidates=[ip for ip in candidates if ip in set(doh_values)])
        report.verdict = build_verdict(report)
        tested_system, total_system = system_ip_coverage(report)
        emit(StageResult("Verdict", Outcome.OK if report.verdict.kind.value.startswith("OK") else Outcome.WARNING,
                         report.verdict.kind.value + ": " + report.verdict.summary,
                         {
                             "confidence": report.verdict.confidence,
                             "recommendations": report.verdict.recommendations,
                             "system_ips_tested": tested_system,
                             "system_ips_total": total_system,
                         }))
        return report

    def _compare_dns(self, report: CheckReport, emit: ProgressCallback) -> None:
        """Report DNS disagreement as evidence, never as a conclusion by itself.

        Authoritative and CDN-backed names routinely return different anycast or
        geo-routed addresses to different recursive resolvers. A later verdict
        therefore requires a reachability/TLS discrepancy before calling this
        poisoning.
        """
        if not self.options.enable_doh:
            emit(StageResult("DNS comparison", Outcome.SKIPPED,
                             "Сравнение пропущено: DoH отключён."))
            return
        system = set(report.system_ips)
        doh = {ip for values in report.doh_ips.values() for ip in values}
        if not system or not doh:
            emit(StageResult("DNS comparison", Outcome.SKIPPED,
                             "Сравнение пропущено: один из источников DNS не дал адресов."))
            return
        overlap = sorted(system & doh)
        if overlap:
            emit(StageResult("DNS comparison", Outcome.OK,
                             "Ответы DNS частично совпадают.", {"overlap": overlap}))
            return
        emit(StageResult("DNS comparison", Outcome.WARNING,
                         "Ответы system DNS и DoH не пересекаются; для CDN/GeoDNS это может быть нормой.",
                         {"system_addresses": sorted(system), "doh_addresses": sorted(doh)}))

    def _check_tcp(self, addresses: list[str], report: CheckReport, emit: ProgressCallback) -> None:
        started = time.perf_counter()
        ports = [443] + ([80] if self.options.test_port_80 else [])
        for address in addresses:
            for port in ports:
                report.tcp.append(self._tcp_attempt(address, port))
        successes = sum(x.outcome is Outcome.OK for x in report.tcp)
        emit(StageResult("TCP", Outcome.OK if successes else Outcome.FAILED,
                         f"Успешных handshake: {successes}/{len(report.tcp)}.",
                         {"attempts": [vars_for(a) for a in report.tcp]}, self._elapsed(started)))

    def _check_tls(self, addresses: list[str], domain: str, report: CheckReport, emit: ProgressCallback) -> None:
        started = time.perf_counter()
        reachable = self._unique(x.address for x in report.tcp if x.port == 443 and x.outcome is Outcome.OK)
        for address in reachable:
            report.tls_with_sni.append(self._tls_attempt(address, domain))
            report.tls_without_sni.append(self._tls_attempt(address, None))
        successful = sum(x.outcome is Outcome.OK for x in report.tls_with_sni)
        outcome = Outcome.OK if successful else (Outcome.FAILED if reachable else Outcome.SKIPPED)
        tested_system, total_system = system_ip_coverage(report)
        emit(StageResult("TLS/SNI", outcome,
                         f"TLS с SNI: {successful}/{len(report.tls_with_sni)} успешно; контроль без SNI: "
                         f"{sum(x.outcome is Outcome.OK for x in report.tls_without_sni)}/{len(report.tls_without_sni)}.",
                         {
                             "with_sni": [vars_for(a) for a in report.tls_with_sni],
                             "without_sni": [vars_for(a) for a in report.tls_without_sni],
                             "system_ips_tested": tested_system,
                             "system_ips_total": total_system,
                         },
                         self._elapsed(started)))

    def _check_tls_cert(self, domain: str, report: CheckReport, emit: ProgressCallback) -> None:
        reachable = self._unique(x.address for x in report.tcp if x.port == 443 and x.outcome is Outcome.OK)
        if not reachable:
            emit(StageResult("TLS cert", Outcome.SKIPPED,
                             "Нет TCP-доступного адреса на порту 443 для проверки сертификата."))
            return
        started = time.perf_counter()
        cert_info = self._fetch_tls_cert(reachable[0], domain)
        report.tls_cert = cert_info
        if cert_info.verified:
            san_note = f"; SAN: {len(cert_info.san)}{'+' if cert_info.san_truncated else ''}" if cert_info.san else ""
            summary = (
                f"Подтверждён ({cert_info.address}); issuer: {cert_info.issuer or '—'}; "
                f"до: {cert_info.not_after or '—'}{san_note}."
            )
            outcome = Outcome.OK
        else:
            summary = f"Проверка не прошла ({cert_info.address}): {cert_info.verify_error or 'ошибка TLS'}."
            outcome = Outcome.WARNING
        emit(StageResult("TLS cert", outcome, summary, vars_for(cert_info), self._elapsed(started)))

    def _check_http(self, domain: str, report: CheckReport, emit: ProgressCallback,
                    doh_candidates: list[str] | None = None) -> None:
        started = time.perf_counter()
        via_ip: str | None = None
        try:
            if not report.system_ips and doh_candidates:
                reachable_doh = [
                    x.address for x in report.tcp
                    if x.port == 443 and x.outcome is Outcome.OK and x.address in set(doh_candidates)
                ]
                via_ip = reachable_doh[0] if reachable_doh else doh_candidates[0]
                status_code, headers = self._http_probe_via_ip(via_ip, domain)
                report.http_via_ip = via_ip
            else:
                with httpx.Client(timeout=self.options.timeout_seconds, follow_redirects=False, trust_env=False,
                                  headers={"User-Agent": self._safe_user_agent(self.options.user_agent)}) as client:
                    response = client.head(f"https://{domain}/")
                    if response.status_code == 405:
                        response = client.get(f"https://{domain}/", headers={"Range": "bytes=0-2048"})
                status_code = response.status_code
                headers = {key.lower(): value for key, value in response.headers.items()}
            report.http_status = status_code
            report.http_url = f"https://{domain}/"
            report.http_headers = headers
            redirect_location, redirect_host, cross_domain = self._redirect_info(
                domain, status_code, headers.get("location")
            )
            report.http_redirect_location = redirect_location
            report.http_cross_domain_redirect = cross_domain
            report.http_suspected_hijack = self._looks_hijacked_parts(status_code, headers)
            is_451 = status_code == 451
            status = Outcome.WARNING if (report.http_suspected_hijack or is_451) else Outcome.OK
            parts = [f"HTTPS HTTP {status_code}"]
            if via_ip:
                parts.append(f"(через DoH IP {via_ip})")
            if is_451:
                parts.append("(Unavailable For Legal Reasons)")
            summary = " ".join(parts)
            if cross_domain:
                summary += f"; редирект на другой хост: {redirect_host or redirect_location}"
            summary += "."
            emit(StageResult("HTTP", status, summary,
                             {
                                 "url": report.http_url,
                                 "headers": report.http_headers,
                                 "suspected_hijack": report.http_suspected_hijack,
                                 "redirect_location": report.http_redirect_location,
                                 "redirect_host": redirect_host,
                                 "cross_domain_redirect": report.http_cross_domain_redirect,
                                 "via_ip": via_ip,
                                 "source": "doh_fallback" if via_ip else "system_dns",
                             },
                             self._elapsed(started)))
        except (httpx.HTTPError, OSError, ssl.SSLError, ValueError) as exc:
            report.http_error = self._safe_error(exc)
            detail = f" (через DoH IP {via_ip})" if via_ip else ""
            emit(StageResult("HTTP", Outcome.FAILED, f"HTTPS-запрос{detail} не выполнен: {report.http_error}",
                             {"via_ip": via_ip, "source": "doh_fallback" if via_ip else "system_dns"},
                             elapsed_ms=self._elapsed(started)))

    def _http_probe_via_ip(self, address: str, domain: str) -> tuple[int, dict[str, str]]:
        """Verified HTTPS HEAD (fallback GET on 405) directly against a resolved DoH IP."""
        status_code, headers = self._raw_https_request(address, domain, "HEAD")
        if status_code == 405:
            status_code, headers = self._raw_https_request(address, domain, "GET", ("Range: bytes=0-2048",))
        return status_code, headers

    def _raw_https_request(self, address: str, domain: str, method: str,
                           extra_headers: tuple[str, ...] = ()) -> tuple[int, dict[str, str]]:
        context = ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        user_agent = self._safe_user_agent(self.options.user_agent)
        header_lines = [
            f"{method} / HTTP/1.1",
            f"Host: {domain}",
            f"User-Agent: {user_agent}",
            *extra_headers,
            "Connection: close",
            "",
            "",
        ]
        payload = "\r\n".join(header_lines).encode("latin-1", errors="replace")
        raw_buffer = bytearray()
        with socket.create_connection((address, 443), timeout=self.options.timeout_seconds) as raw:
            with context.wrap_socket(raw, server_hostname=domain) as secure:
                secure.sendall(payload)
                while b"\r\n\r\n" not in raw_buffer and len(raw_buffer) < _MAX_HTTP_HEADER_BYTES:
                    chunk = secure.recv(min(4096, _MAX_HTTP_HEADER_BYTES - len(raw_buffer)))
                    if not chunk:
                        break
                    raw_buffer.extend(chunk)
        return self._parse_http_head(bytes(raw_buffer))

    @staticmethod
    def _parse_http_head(data: bytes) -> tuple[int, dict[str, str]]:
        if not data:
            raise ValueError("Пустой HTTP-ответ.")
        head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1")
        lines = head.split("\r\n")
        match = re.match(r"^HTTP/\d+\.\d+\s+(\d{3})(?:\s|$)", lines[0])
        if not match:
            raise ValueError("Некорректная строка статуса HTTP.")
        status_code = int(match.group(1))
        if not (100 <= status_code <= 599):
            raise ValueError("Недопустимый код статуса HTTP.")
        headers: dict[str, str] = {}
        for line in lines[1 : _MAX_HTTP_HEADER_LINES + 1]:
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            key = key.strip().lower()
            if key:
                headers[key] = value.strip()
        return status_code, headers

    def _resolve_system(self, domain: str) -> list[str]:
        try:
            entries = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
        except OSError:
            return []
        return self._unique(item[4][0] for item in entries)

    def _resolve_doh(self, endpoint: str, domain: str) -> list[str]:
        records: list[str] = []
        with httpx.Client(timeout=self.options.timeout_seconds, follow_redirects=False, trust_env=False) as client:
            for record_type in ("A", "AAAA"):
                response = client.get(endpoint, params={"name": domain, "type": record_type},
                                      headers={"Accept": "application/dns-json"})
                response.raise_for_status()
                payload = response.json()
                if not isinstance(payload, dict):
                    raise ValueError("DoH response must be a JSON object")
                status = payload.get("Status", 0)
                if type(status) is not int or status != 0:
                    raise ValueError("DoH resolver returned an invalid or unsuccessful DNS status")
                answers = payload.get("Answer", [])
                if not isinstance(answers, list):
                    raise ValueError("DoH Answer must be an array")
                for answer in answers:
                    if not isinstance(answer, dict):
                        raise ValueError("DoH answer must be an object")
                    expected = 1 if record_type == "A" else 28
                    kind = answer.get("type", expected)
                    if type(kind) is not int:
                        raise ValueError("DoH answer type must be an integer")
                    if kind != expected:
                        continue  # e.g. CNAME; not an address for this query
                    value = answer.get("data")
                    if not isinstance(value, str):
                        raise ValueError("DoH address must be a string")
                    try:
                        address = ipaddress.ip_address(value)
                    except ValueError as exc:
                        raise ValueError("DoH answer contains an invalid address") from exc
                    if address.version != (4 if record_type == "A" else 6):
                        raise ValueError("DoH address family does not match the query")
                    records.append(str(address))
        return self._unique(records)

    def _tcp_attempt(self, address: str, port: int) -> TcpAttempt:
        started = time.perf_counter()
        try:
            with socket.create_connection((address, port), timeout=self.options.timeout_seconds):
                return TcpAttempt(address, port, Outcome.OK, self._elapsed(started))
        except OSError as exc:
            kind = self._socket_error_kind(exc)
            return TcpAttempt(address, port, Outcome.FAILED, self._elapsed(started), kind, self._safe_error(exc))

    def _tls_attempt(self, address: str, sni: str | None) -> TlsAttempt:
        started = time.perf_counter()
        # Verification is intentionally disabled here: this probe isolates TLS transport/SNI
        # behaviour. Certificate inspection and HTTPS perform standard validation separately.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            with socket.create_connection((address, 443), timeout=self.options.timeout_seconds) as raw:
                with context.wrap_socket(raw, server_hostname=sni) as secure:
                    cipher = secure.cipher()
                    return TlsAttempt(address, sni, Outcome.OK, self._elapsed(started), tls_version=secure.version(),
                                      cipher=cipher[0] if cipher else None)
        except (OSError, ssl.SSLError) as exc:
            kind = "reset" if isinstance(exc, ConnectionResetError) else ("tls" if isinstance(exc, ssl.SSLError) else self._socket_error_kind(exc))
            return TlsAttempt(address, sni, Outcome.FAILED, self._elapsed(started), kind, self._safe_error(exc))

    def _fetch_tls_cert(self, address: str, domain: str) -> TlsCertificateInfo:
        context = ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            with socket.create_connection((address, 443), timeout=self.options.timeout_seconds) as raw:
                with context.wrap_socket(raw, server_hostname=domain) as secure:
                    cert = secure.getpeercert() or {}
                    issuer = self._format_rdn(cert.get("issuer"))
                    san, san_truncated = self._extract_san(cert.get("subjectAltName"))
                    raw_not_after = cert.get("notAfter")
                    not_after = raw_not_after if isinstance(raw_not_after, str) else None
                    return TlsCertificateInfo(
                        address=address,
                        sni=domain,
                        verified=True,
                        issuer=issuer,
                        san=san,
                        san_truncated=san_truncated,
                        not_after=not_after,
                    )
        except (OSError, ssl.SSLError) as exc:
            return TlsCertificateInfo(
                address=address,
                sni=domain,
                verified=False,
                verify_error=self._safe_error(exc),
            )

    @classmethod
    def _format_rdn(cls, rdn_seq: object) -> str | None:
        if not isinstance(rdn_seq, tuple):
            return None
        preferred: dict[str, str] = {}
        fallback: list[str] = []
        labels = {"commonName": "CN", "organizationName": "O", "countryName": "C"}
        for rdn in rdn_seq:
            if not isinstance(rdn, tuple):
                continue
            for item in rdn:
                if not isinstance(item, tuple) or len(item) != 2:
                    continue
                key, value = item
                if not isinstance(key, str) or not isinstance(value, str):
                    continue
                clean = cls._safe_text(value, 120)
                if key in labels:
                    preferred.setdefault(labels[key], clean)
                fallback.append(f"{key}={clean}")
        parts = [f"{tag}={preferred[tag]}" for tag in ("CN", "O", "C") if tag in preferred]
        result = ", ".join(parts) if parts else ", ".join(fallback)
        return result[:240] or None

    @classmethod
    def _extract_san(cls, san_seq: object) -> tuple[list[str], bool]:
        if not isinstance(san_seq, tuple):
            return [], False
        entries: list[str] = []
        truncated = False
        for item in san_seq:
            if not isinstance(item, tuple) or len(item) != 2:
                continue
            kind, value = item
            if kind not in {"DNS", "IP Address"} or not isinstance(value, str):
                continue
            if len(entries) >= _MAX_SAN_ENTRIES:
                truncated = True
                break
            clean = cls._safe_text(value, _MAX_SAN_LENGTH)
            if len(value) > _MAX_SAN_LENGTH:
                truncated = True
            entries.append(clean)
        return entries, truncated

    @classmethod
    def _select_candidates(cls, system_ips: list[str], doh_ips: list[str], max_ips: int) -> list[str]:
        """Allocate probe slots separately to system DNS and DoH, preferring IPv4 in each."""
        if max_ips <= 0:
            return []
        system_ordered = cls._prefer_ipv4(cls._unique(system_ips))
        doh_ordered = cls._prefer_ipv4(cls._unique(doh_ips))
        if not system_ordered:
            return doh_ordered[:max_ips]
        if not doh_ordered:
            return system_ordered[:max_ips]
        system_quota = (max_ips + 1) // 2
        doh_quota = max_ips - system_quota
        selected = system_ordered[:system_quota]
        seen = set(selected)
        doh_picked: list[str] = []
        for address in doh_ordered:
            if address not in seen:
                doh_picked.append(address)
                seen.add(address)
                if len(doh_picked) >= doh_quota:
                    break
        selected.extend(doh_picked)
        if len(selected) < max_ips:
            for address in system_ordered[system_quota:] + doh_ordered:
                if address not in seen:
                    selected.append(address)
                    seen.add(address)
                    if len(selected) >= max_ips:
                        break
        return selected

    @classmethod
    def _prefer_ipv4(cls, addresses: list[str]) -> list[str]:
        return sorted(addresses, key=lambda address: 0 if cls._ip_version(address) == 4 else 1)

    @staticmethod
    def _ip_version(address: str) -> int:
        try:
            return ipaddress.ip_address(address).version
        except ValueError:
            return 99

    @classmethod
    def _looks_hijacked(cls, response: httpx.Response) -> bool:
        return cls._looks_hijacked_parts(response.status_code, {k.lower(): v for k, v in response.headers.items()})

    @staticmethod
    def _looks_hijacked_parts(status_code: int, headers: dict[str, str]) -> bool:
        location = headers.get("location", "").lower()
        server = headers.get("server", "").lower()
        return (
            status_code in _REDIRECT_CODES and any(marker in location for marker in _HIJACK_MARKERS)
        ) or any(marker in server for marker in _HIJACK_MARKERS)

    @classmethod
    def _redirect_info(cls, domain: str, status_code: int, location: str | None) -> tuple[str | None, str | None, bool]:
        if status_code not in _REDIRECT_CODES or not location:
            return None, None, False
        clean_location = cls._safe_text(location, 512)
        parsed = urlparse(location.strip())
        if not parsed.netloc or not parsed.hostname:
            return clean_location, None, False
        raw_host = parsed.hostname.removesuffix(".").lower()
        try:
            target_host = raw_host.encode("idna").decode("ascii")
        except UnicodeError:
            return clean_location, cls._safe_text(raw_host, 253), True
        return clean_location, target_host, target_host != domain

    @classmethod
    def _validate_options(cls, options: ProbeOptions) -> None:
        if isinstance(options.max_ips, bool) or not isinstance(options.max_ips, int) or options.max_ips < 1:
            raise ValueError("Параметр max_ips должен быть целым числом не меньше 1.")
        if options.doh_url is not None:
            cls._validate_doh_url(options.doh_url)

    @classmethod
    def _validate_doh_url(cls, value: str) -> str:
        url = value.strip()
        if not url or any(not char.isprintable() or char.isspace() for char in url):
            raise ValueError("URL DoH содержит пробелы или управляющие символы.")
        parsed = urlparse(url)
        if parsed.scheme.lower() != "https":
            raise ValueError("URL DoH должен использовать схему https://.")
        if parsed.username or parsed.password:
            raise ValueError("URL DoH не должен содержать учётные данные.")
        if parsed.fragment:
            raise ValueError("URL DoH не должен содержать фрагмент (#...).")
        try:
            _ = parsed.port
        except ValueError as exc:
            raise ValueError("URL DoH содержит некорректный порт.") from exc
        hostname = (parsed.hostname or "").removesuffix(".").lower()
        if not hostname:
            raise ValueError("URL DoH не содержит имени хоста.")
        if hostname == "localhost" or hostname.endswith(".localhost"):
            raise ValueError("URL DoH не должен указывать на localhost.")
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError:
            cls._normalise_domain(hostname)
        else:
            if (
                address.is_loopback
                or address.is_private
                or address.is_link_local
                or address.is_multicast
                or address.is_unspecified
                or address.is_reserved
            ):
                raise ValueError("URL DoH не должен указывать на внутренний или служебный IP-адрес.")
        return url

    @staticmethod
    def _normalise_domain(value: str) -> str:
        value = value.strip()
        if any(not char.isprintable() or char.isspace() for char in value):
            raise ValueError("Домен или URL содержит пробелы или управляющие символы.")
        if "://" in value:
            value = urlparse(value).hostname or ""
        value = value.removesuffix(".").lower()
        try:
            value = value.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("Введите корректное доменное имя.") from exc
        if not value or len(value) > 253 or any(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) is None
                for label in value.split(".")):
            raise ValueError("Введите корректное доменное имя, без пути и пробелов.")
        return value

    @staticmethod
    def _unique(values: object) -> list[str]:
        return list(dict.fromkeys(str(value) for value in values))

    @staticmethod
    def _elapsed(started: float) -> float:
        return round((time.perf_counter() - started) * 1000, 1)

    @staticmethod
    def _socket_error_kind(exc: OSError) -> str:
        if isinstance(exc, TimeoutError) or getattr(exc, "errno", None) in {10060, 110}:
            return "timeout"
        if isinstance(exc, ConnectionResetError) or getattr(exc, "errno", None) in {10054, 104}:
            return "reset"
        if getattr(exc, "errno", None) in {10065, 113}:
            return "unreachable"
        return "socket"

    @staticmethod
    def _safe_text(value: str, limit: int) -> str:
        cleaned = "".join(char if char.isprintable() else " " for char in value).strip()
        return cleaned[:limit]

    @classmethod
    def _safe_user_agent(cls, value: str) -> str:
        return cls._safe_text(value, 160) or "net-diag/0.2.0 (+diagnostic)"

    @staticmethod
    def _safe_error(exc: BaseException) -> str:
        message = str(exc).strip().replace("\n", " ").replace("\r", " ")
        return message[:240] or exc.__class__.__name__


def vars_for(item: object) -> dict[str, object]:
    """slots dataclasses do not expose __dict__; serialise their public fields."""
    from dataclasses import asdict
    return asdict(item)
