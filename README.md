# Pastuh

Учебный SIEM: контроль целостности файлов (FIM) и разбор SSH/Apache логов в один
журнал JSONL. Финальная сцена — Docker-контейнер на Debian, где работают и FIM,
и оба лог-источника.

```text
watchdog (файлы)   ─┐
                    ├─► очередь ─► один Worker ─► JSONL
tailer (SSH/Apache) ─┘                │
                                      └─► правила ─► alert
```

## Файлы

| Файл | Что делает |
|---|---|
| `main.py` | собирает всё и аккуратно останавливает |
| `config.py` | константы, env, `in_scope()`, `observer_targets()` |
| `models.py` | очередь и `STOP` |
| `collectors/watch_event.py` | файловое событие → очередь |
| `collectors/log_tail.py` | дочитывает логи по offset → очередь |
| `parsers.py` | `parse_sshd`, `parse_apache` |
| `processing/work_files.py` | Worker: хеши, baseline, разбор строк |
| `processing/rules.py` | SSH brute force и HTTP-статусы |
| `storage/reader.py` | `BaselineReader` + `baseline_key` |
| `storage/writer.py` | JSONL с ротацией |
| `manage.py` | CLI baseline: `enroll`, `remove`, `show` |

## Запуск (Debian + Docker)

Отслеживаемый каталог задаётся на хосте через `WATCH_DIR` (по умолчанию `./watch`), логи берутся из настоящего `/var/log` в режиме read-only.

```bash
mkdir -p watch
export WATCH_DIR=$PWD/watch

docker compose up -d
docker compose logs -f pastuh
```

Журнал:

```bash
docker compose exec pastuh tail -20 /state/events.jsonl
```

Событие FIM — изменить любой файл в отслеживаемом каталоге:

```bash
echo "v2" >> watch/test.txt
```

Сброс состояния (журнал, baseline, курсоры):

```bash
docker compose down -v
```

## Baseline

```bash
docker compose exec pastuh python manage.py enroll /watch/sample.txt
docker compose exec pastuh python manage.py show
docker compose exec pastuh python manage.py remove /watch/sample.txt
```

`enroll` и `remove` — единственный способ менять baseline; Worker его только читает.

## Тесты

```bash
python3 tests/checks.py                              # на Debian с watchdog
docker compose run --rm pastuh python tests/checks.py  # внутри Debian-образа
```

## Конфигурация

| Переменная | Смысл |
|---|---|
| `SIEM_STATE_DIR` | каталог состояния (journal, baseline, cursors) |
| `SIEM_TARGETS` | `[{"path":"/watch","recursive":true}]` |
| `SIEM_LOG_SOURCES` | `[{"kind":"sshd","path":"/logs/auth.log"}]` |
| `SIEM_LOG_POLL_INTERVAL` | период опроса логов |
| `SIEM_SSH_FAIL_THRESHOLD` / `SIEM_SSH_FAIL_WINDOW` | порог и окно SSH |
| `SIEM_SSH_TIMEZONE` | IANA timezone источника SSH; Compose по умолчанию использует `Europe/Chisinau`, можно переопределить |
| `SIEM_HTTP_FAIL_THRESHOLD` / `SIEM_HTTP_FAIL_WINDOW` | порог и окно для 403 с одного IP |
| `SIEM_APACHE_ALERT_STATUSES` | `[401,500,502,503]` |
| `WATCH_DIR` (compose) | хостовый каталог, монтируемый в `/watch` |

На Debian Compose подключает только `/var/log/auth.log` и `/var/log/apache2/access.log`, оба read-only. Убедись, что оба файла существуют и доступны Docker до запуска. На Debian 12 `auth.log` может отсутствовать без rsyslog; расположение и формат SSH-записей зависят от конфигурации системы. Приложение не настраивает rsyslog или Apache за тебя.

Локально без Docker:

```bash
SIEM_STATE_DIR=/tmp/siem-state \
SIEM_TARGETS='[{"path":"/srv/watch","recursive":true}]' \
SIEM_LOG_SOURCES='[{"kind":"sshd","path":"/var/log/auth.log"},{"kind":"apache","path":"/var/log/apache2/access.log"}]' \
python main.py
```

## Поддерживаемые форматы

**SSH** — Debian `/var/log/auth.log`, `sshd` или `sshd-session`:

```text
Nov 16 09:00:01 host sshd[1234]: Failed password for invalid user admin from 203.0.113.9 port 4022 ssh2
```

**Apache** — Common Log Format, поля Combined читаются, если есть:

```text
192.0.2.50 - demo [16/Nov/2026:09:00:01 +0000] "GET / HTTP/1.1" 200 1043 "-" "curl/8.5.0"
```

Остальное пишется как `status: "unparsed"` и не теряется.

## Ограничения

* один Worker: медленный хеш задерживает лог-строки;
* хвост старого файла может потеряться при `rename`-ротации;
* в `auth.log` нет года — берётся текущий;
* правила простые: порог и окно, без корреляции;
* контейнеру доступны только выбранные файлы SSH/Apache логов в режиме ro; `/etc` и остальная ФС хоста не монтируются;
* на Debian проверены реальные FIM/Apache события, `http_403_flood` и `ssh_bruteforce`; SSH syslog-время требует `SIEM_SSH_TIMEZONE`, так как в строке нет года и зоны;
* версионирование файлов и ручное восстановление в staging ещё не реализованы.
