# net-diag — руководство на русском

[![tests](https://github.com/aspensors/net-diag/actions/workflows/tests.yml/badge.svg)](https://github.com/aspensors/net-diag/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](../LICENSE)

`net-diag` — диагностическая утилита Python 3.10+ для наблюдения за проблемами доступа к домену на уровнях DNS, TCP, TLS/SNI и HTTPS. Она не изменяет настройки сети и не пытается обходить ограничения: результат — воспроизводимый отчёт для пользователя, владельца сервиса или сетевого администратора. [English README](../README.md).

## Как устроена проверка

```text
домен
  ├─ System DNS (socket.getaddrinfo) ─┐
  ├─ Cloudflare DoH + Google DoH ─────┼─ сравнение IP (либо --doh / --no-doh)
  ├─ TCP connect :443 (опция :80) ───┼─ RTT / reset / timeout / unreachable
  ├─ TLS ClientHello с SNI и без SNI ┼─ транспортное сравнение (CERT_NONE)
  ├─ TLS-сертификат (первый :443 IP) ─┼─ проверенные issuer / SAN / срок / ошибка
  └─ HTTPS HEAD/GET ─────────────────┴─ код / Location / Server / DoH-фолбэк
                                              ↓
                                       verdict + рекомендации
```

- Изолированное ядро `net_diag/core/`: только стандартная библиотека и `httpx`, без GUI/Rich.
- CLI на Rich: live-этапы, буквальный вывод внешнего текста (без интерпретации разметки и управляющих символов), экспорт JSON.
- Опциональный тёмный CustomTkinter GUI (`[gui]`): список доменов, запуск по `Enter`, кнопка `Стоп` (остановка между доменами), сводка по пакету (`OK: N · Проблем: M`), экспорт JSON.
- Раздельная квота кандидатов IP: `--max-ips` делится между system DNS и DoH, внутри каждой квоты IPv4 идут раньше IPv6. Если один источник дал меньше адресов, остаток добирается из второго.
- Проверенный HTTPS-фолбэк через DoH IP: если системный DNS пуст, а DoH нашёл адреса, HTTPS-проба идёт напрямую к DoH IP с `Host: <domain>`, `server_hostname=<domain>` и полной проверкой сертификата (`ssl.create_default_context()`).
- Общий дедлайн на домен через отдельный `spawn`-процесс: зависший системный DNS можно остановить, сохранив завершённые этапы.

## Установка

### CLI через pipx или pip

```bash
pipx install git+https://github.com/aspensors/net-diag.git
net-diag --help
```

Или в виртуальном окружении из локального клона:

```bash
git clone https://github.com/aspensors/net-diag.git
cd net-diag
python -m venv .venv
source .venv/bin/activate
python -m pip install .
net-diag --help
```

Для запуска без установки пакета используйте `python -m pip install -r requirements-cli.txt`, затем `python main.py --help` или `python -m net_diag --help`.

### Графический режим (опционально)

В Arch Linux сначала установите пакет `tk`, затем extra `[gui]`:

```bash
sudo pacman -Syu --needed tk
python -m pip install ".[gui]"
net-diag --gui
```

В Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install ".[gui]"
.venv\Scripts\net-diag.exe --gui
```

Запуск `net-diag` без аргументов открывает GUI. На серверах и в окружениях без графической сессии достаточно базовой CLI-установки (без `customtkinter` и `tk`).

## Запуск CLI

```bash
# один домен
net-diag example.com

# несколько доменов, лимит 6 IP, таймаут 10 с, дедлайн 30 с, JSON-отчёт
net-diag example.com example.org --timeout 10 --deadline 30 --max-ips 6 --json report.json

# файл со списком доменов (UTF-8 / UTF-8-BOM, # — комментарий)
net-diag --file domains.txt --port-80

# собственный HTTPS DoH (application/dns-json) или отключение DoH
net-diag example.com --doh https://dns.google/resolve
net-diag example.com --no-doh

# принудительный запуск GUI
net-diag --gui
```

Опции `--doh` и `--no-doh` взаимоисключающие. Пользовательский `--doh` должен использовать схему `https://` без учётных данных, фрагмента (`#...`), `localhost` и приватных/loopback/link-local IP-литералов. Файлы `--file` в кодировке не UTF-8 (например, UTF-16 или cp1251) возвращают понятное сообщение и код `2` без traceback.

## Скриншоты реальных запусков

Вывод CLI (Rich) и тёмный GUI (CustomTkinter, Windows) на `example.com`:

![Вывод net-diag CLI для example.com](cli-example.svg)

![net-diag GUI для example.com](gui-example.png)

## Вердикты

| Вердикт | Условие | Комментарий |
| --- | --- | --- |
| `DNS Poisoning Detected` | Ответы system DNS и DoH не пересекаются, TLS не прошёл на **всех** system IP и прошёл на DoH IP | Эвристика расхождения маршрутов; при непроверенных system IP остаётся консервативной (в сводке пишется `Проверено system IP: X/Y`) |
| `HTTP Hijack / Redirect Block` | `Location` (на редиректе) или `Server` содержит маркеры страницы-посредника | Проверьте заголовки, сертификат и другую сеть |
| `HTTP 451: Unavailable For Legal Reasons` | Получен HTTP `451` (проверяется до `application_reachable`, даже если TLS успешен) | Нейтральное наблюдение: 451 может отдавать сам сервис, CDN или оператор сети |
| `IP Blacklist / TCP Drop` | Есть попытки TCP/443, все завершились `timeout`/`reset`/`unreachable`, нет успешного TLS/HTTP | Проверьте маршрут, firewall и ACL |
| `DPI SNI Block` | TCP/443 работает, все TLS с SNI неудачны, а контроль без SNI прошёл на **том же IP** | Совместимо с несколькими причинами, не доказывает наличие DPI |
| `OK: Clean` | Есть успешная TLS/SNI-проба или HTTP-ответ без маркеров и без `451` | Не гарантирует успех всех этапов |
| `Inconclusive` | Недостаточно успешных проб или сработал дедлайн (`timed_out: true`) | Повторите проверку позже или из другой сети |

Кросс-доменный редирект (например, `example.com` → `www.example.com`) фиксируется в `http_cross_domain_redirect` и в деталях этапа `HTTP`, но сам по себе не считается `HTTP Hijack / Redirect Block`.

Проверка TLS-сертификата выполняется **один раз** на первом TCP/443-доступном IP через `ssl.create_default_context()` и сохраняет `verified`, `issuer`, `not_after`, `san` (не более 16 записей, до 128 символов каждая) и `verify_error`. Контрольные пробы `CERT_NONE` остаются строго для изоляции SNI.

## Коды завершения и дедлайн

- `0`: отчёты построены для всех доменов без превышения дедлайна.
- `1`: превышен дедлайн, частичная ошибка диагностики или ошибка сохранения JSON (успешные и частичные отчёты всё равно записываются в `--json`).
- `2`: ошибка аргументов/опций, нечитаемый или не-UTF-8 `--file`, либо ни одного отчёта.

Для программного использования применяйте `net_diag.core.runner.DiagnosticRunner(ProbeOptions(...)).check(domain)` под `if __name__ == "__main__":`.

## Что НЕ входит в задачи проекта

- Обход блокировок, прокси/VPN-модули, автоподмена системного DNS.
- Фоновый мониторинг, алерты и планировщик.
- Веб-интерфейс, WHOIS/GeoIP, парсинг HTML-тела страниц.

## Тесты и разработка

```bash
python -m pip install -r requirements-cli.txt
python -m unittest discover -s tests -v
```

Тесты работают офлайн (заглушки сети + настоящие дочерние процессы для проверки дедлайна). CI запускает тесты и smoke-проверку установки `pip install --no-deps .` + `net-diag --help` на Python 3.10–3.14 (Ubuntu) и Python 3.12 (Windows).

## Лицензия

[MIT](../LICENSE). История изменений — в [CHANGELOG.md](../CHANGELOG.md).
