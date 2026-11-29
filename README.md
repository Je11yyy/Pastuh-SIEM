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
| `manage.py` | CLI baseline и версий файлов: `enroll`, `remove`, `show`, `snapshot`, `versions`, `restore`, `delete-version` |

## Запуск (Debian + Docker)

Отслеживаемый каталог задаётся на хосте через `WATCH_DIR` (по умолчанию `./watch`), логи берутся из настоящего `/var/log` в режиме read-only.

```bash
mkdir -p watch backups restore-staging
export WATCH_DIR=$PWD/watch

docker compose up -d
docker compose logs -f pastuh
```

`backups/` подключается в контейнер как `/backups`, а `restore-staging/` — как `/staging`. Оба каталога находятся вне `/watch`. Монтирования SSH- и Apache-логов доступны только для чтения.

### Отслеживание файлов и каталогов вне `WATCH_DIR`

Контейнер видит только файлы, которые Docker подключил внутрь `/watch`. Чтобы наблюдать выбранный путь хоста, добавь bind mount в `volumes` сервиса `pastuh`, направив его в отдельный путь внутри `/watch`. Например:

```yaml
      - /path/to/test:/watch/home-test:ro
      - /etc/hosts:/watch/hosts:ro
```

После применения конфигурации, например командой `docker compose up -d --force-recreate`, FIM будет наблюдать подключённые пути рекурсивно. Файл `/path/to/test/demo.txt` будет доступен как `/watch/home-test/demo.txt`, а `/etc/hosts` — как `/watch/hosts`. Для ручного снимка указывается именно контейнерный путь:

```bash
docker compose exec pastuh python manage.py snapshot /watch/home-test/demo.txt
docker compose exec pastuh python manage.py snapshot /watch/hosts
```

Каталог тоже можно подключить целиком, например `/etc:/watch/etc:ro`, но это предоставляет контейнеру доступ ко всему `/etc`; для демонстрации и обычного использования безопаснее подключать только нужные файлы или каталоги. Режим `:ro` защищает источник от записи из контейнера и не мешает FIM или созданию снимка. Путь источника на хосте должен существовать. Подключённый внешний файл отображается внутри корня `/watch`, поэтому проходит обычные ограничения snapshot: обычный файл, не symlink, размер до 1 MiB. Снимки создаются вручную, не автоматически при FIM-событии.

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

## Версии файлов

Snapshot создаётся оператором явно, не автоматически при FIM-событии. Источник — один обычный файл внутри `/watch`, не symlink, размером не более 1 MiB. Всего хранится не больше 20 версий; при заполнении новая версия не создаётся, старые автоматически не удаляются.

```bash
docker compose exec pastuh python manage.py snapshot /watch/sample.txt
docker compose exec pastuh python manage.py versions /watch/sample.txt
docker compose exec pastuh python manage.py versions
docker compose exec pastuh python manage.py restore <version-id>
docker compose exec pastuh python manage.py delete-version <version-id>
```

`restore` сверяет размер и SHA-256 snapshot, затем записывает файл по тому же относительному пути под `/staging`. Path traversal и уже существующий файл назначения запрещены; оригинал не перезаписывается.
При достижении лимита 20 сначала удали выбранную версию явной командой `delete-version`; автоматического удаления старых версий нет.

## Тесты

```bash
python3 tests/checks.py                              # на Debian с watchdog
docker compose run --rm pastuh python tests/checks.py  # внутри Debian-образа
```

## Конфигурация

| Переменная | Смысл |
|---|---|
| `SIEM_STATE_DIR` | каталог состояния (journal, baseline, cursors) |
| `SIEM_BACKUP_DIR` / `SIEM_STAGING_DIR` | каталоги версий и staging для ручного восстановления |
| `SIEM_WATCH_ROOT` | корень, из которого разрешены snapshots; в Docker — `/watch` |
| `SIEM_TARGETS` | `[{"path":"/watch","recursive":true}]` |
| `SIEM_LOG_SOURCES` | `[{"kind":"sshd","path":"/logs/auth.log"}]` |
| `SIEM_LOG_POLL_INTERVAL` | период опроса логов |
| `SIEM_SSH_FAIL_THRESHOLD` / `SIEM_SSH_FAIL_WINDOW` | порог и окно SSH |
| `SIEM_SSH_TIMEZONE` | IANA timezone источника SSH; Compose по умолчанию использует `Europe/Chisinau`, можно переопределить |
| `SIEM_HTTP_FAIL_THRESHOLD` / `SIEM_HTTP_FAIL_WINDOW` | порог и окно для 403 с одного IP |
| `SIEM_APACHE_ALERT_STATUSES` | `[401,500,502,503]` |
| `WATCH_DIR` (compose) | хостовый каталог, монтируемый в `/watch` |

Базовая конфигурация Compose подключает `/var/log/auth.log` и `/var/log/apache2/access.log`, оба read-only. Дополнительные пути хоста подключаются отдельными bind mounts внутрь `/watch` (см. пример выше). Убедись, что источники существуют и доступны Docker до запуска. На Debian 12 `auth.log` может отсутствовать без rsyslog; расположение и формат SSH-записей зависят от конфигурации системы. Приложение не настраивает rsyslog или Apache за тебя.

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
* контейнер имеет доступ только к явно подключённым Docker mounts; дополнительные файлы и каталоги хоста нужно подключить внутрь `/watch`, а широкие mounts (например, весь `/etc` или корень файловой системы) расширяют доступ контейнера и требуют осторожности;
* на Debian проверены реальные FIM/Apache события, `http_403_flood` и `ssh_bruteforce`; SSH syslog-время требует `SIEM_SSH_TIMEZONE`, так как в строке нет года и зоны;
* snapshots создаются вручную; автоматическая версия при каждом FIM-событии не предусмотрена;
* при заполнении хранилища (20 версий суммарно) новая версия не создаётся, старые автоматически не удаляются;
* restore создаёт копию только в staging и отказывает, если целевой файл уже существует.

## Лицензия

MIT — см. [LICENSE](LICENSE).
