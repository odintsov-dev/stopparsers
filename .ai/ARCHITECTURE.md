# Архитектура

На этапе 2 CLI поддерживает `analyze` и `run`. Команда `run` работает на переднем плане одним процессом, без Telegram и блокировок. События через `logging` идут в stderr, который при запуске под systemd попадает в журнал. Ниже указаны также планируемые модули и интеграции.

## Модули `src/stopparsers/`

| Модуль | Ответственность |
|---|---|
| `__main__.py` | CLI: `check`, `status`, `analyze`, `test-alert`, `bans`, `unban`, `unban-batch`, `flush`, `restore`, `run` |
| `config.py` | чтение `config.toml` (tomllib) и `secrets.env`, валидация, неизменяемые dataclass |
| `cpu.py` | снимки `/proc/stat` и `boot_id`, дельты busy/iowait/steal, длительность серий нагрузки и восстановления |
| `procstat.py` | доли CPU по группам процессов из `/proc/<pid>/stat`, сопоставление по PID и времени старта |
| `logformat.py` | строка nginx `log_format` → regex; пресеты `combined`, `main` |
| `logreader.py` | чтение окна по времени: текущий файл, `.1`, `.N.gz`; поиск границы с конца/двоичный; лимит байт |
| `detector.py` | разбор URL и query, признаки по IP, отбор кандидатов и «одиночных» |
| `report.py` | текстовый отчёт ru/en и JSON по результату анализа окна |
| `botverify.py` | проверка поисковиков: rDNS + прямой DNS, официальные JSON-списки IP (кеш сутки) |
| `whitelist.py` | IP/CIDR из настроек, IP интерфейсов, приватные/loopback/link-local сети (`ipaddress`) |
| `telegram.py` | `getUpdates` long polling, отчёты, кнопки «Да, N»/«Нет»/«Показать IP», постраничный список IP, команды `/status`, `/bans`, `/unban <ip>`, `/unban_batch <id>`, `/test` |
| `ai.py` | необязательный комментарий через `POST {base_url}/chat/completions` |
| `blocker/base.py` | интерфейс блокировщика: `ensure`, `apply(batch)`, `remove(ips)`, `list()`, `flush()` |
| `blocker/nftables.py` | таблица `inet stopparsers`, множества `ban4`/`ban6` с `flags timeout` |
| `storage.py` | миграции SQLite, снимок и серия CPU, инциденты и результаты анализа, удаление старых данных |
| `daemon.py` | цикл раз в 60 с, восстановление состояния, запуск анализа при открытии, события журнала |
| `http.py` | общий HTTP-клиент на `urllib`: прокси, таймауты, маскировка токена в ошибках |

## Поток данных

```text
/proc/stat ──60s──> cpu.py ──серия N мин > порога──> Incident (storage)
/proc/<pid> ──60s──> procstat.py ─────────────────────┘ (сводка по группам)
                                                       │
access.log(.1,.gz) ──окно инцидента──> logreader ──> logformat ──> detector
                                                       │
                       whitelist + botverify ──исключения──> Candidates
                                                       │
                              ai.py (опц., обезличенная сводка) ──> строка комментария
                                                       │
                     Proposal (хеш списка, токен, срок) ──> telegram.py ──> владелец
                                                       │
         callback «Да» ──проверки──> Decision (транзакция) ──> blocker/nftables ──> Batch/Ban
                                                       │
boot: stopparsers-restore.service ──> restore: живые баны с остатком срока, истёкшие удалить
```

## Конечный автомат инцидента

Этап 2 реализует переходы `idle → open → closed`. В состоянии `open` результат анализа может содержать кандидатов, быть диагностическим или неполным. Остальные состояния ниже запланированы.

```text
idle ──N мин > порога──> open ──анализ──> proposed ──«Да»──> applied
                          │                   ├─«Нет»/таймаут──> declined/expired
                          │                   └─нет кандидатов──> diagnostic
open/proposed/... ──M мин < порога восстановления──> closed (кнопки сняты, 1 сообщение)
```

- Первый снимок задаёт точку отсчёта. По умолчанию открытие требует 900 с подряд строго выше 75%, закрытие — 300 с подряд строго ниже 65%. Интервалы определяются по `time.monotonic()`. Задержка до очередного замера учитывает время работы предыдущего.
- Равенство порогу или выход за него прерывают соответствующую серию. Разрыв больше 90 с, неположительный интервал, уменьшение счётчика, нулевая сумма дельт, смена `boot_id`, ошибка чтения CPU или изменение настроек триггера сбрасывают серию. Открытый инцидент сохраняется до подтверждённого восстановления.
- На открытии `WindowReader` читает окно `[started_at, opened_at)` в UTC, включая ротации. Применяются `Detector`, настроенные сети и локальные IP. Журнал содержит ID, границы окна, нагрузку, группы процессов, полноту и счётчики анализа. При закрытии пишется одно событие. IP, URL, User-Agent и строки лога в журнал не передаются.
- CPU групп за последний интервал — прирост `utime + stime` относительно всех тиков хоста для совпавших пар `(pid, starttime)`. Группы — php-fpm, mysqld, nginx, redis, node, docker, other. Процессы без двух снимков пропускаются. Сводка приблизительна и не влияет на переходы.

## nftables

```nft
table inet stopparsers {
  set ban4 { type ipv4_addr; flags timeout; }
  set ban6 { type ipv6_addr; flags timeout; }
  chain prerouting {
    type filter hook prerouting priority -150; policy accept;
    ip  saddr @ban4 tcp dport { 80, 443 } drop
    ip6 saddr @ban6 tcp dport { 80, 443 } drop
    ip  saddr @ban4 udp dport 443 drop
    ip6 saddr @ban6 udp dport 443 drop
  }
}
```

- `prerouting` раньше DNAT: работает для nginx на хосте и в Docker.
- Партия = одна транзакция `nft -f -` с `timeout 7d`. После — сверка `nft -j list set`.
- Удаление проекта: `nft delete table inet stopparsers`.

## Хранилище (SQLite, `/var/lib/stopparsers/state.db`)

Команда `run` требует постоянный файл в `storage.path`. Новая база на Linux создаётся с правами 0600. Первая миграция в `storage.py` создаёт пять таблиц. Неизвестная версия схемы останавливает запуск.

| Таблица | Данные |
|---|---|
| `meta` | версия схемы и состояние CPU для возобновления серии. Показания монотонных часов сравниваются только в пределах одного `boot_id` |
| `cpu_samples` | валидные интервалы, доли busy, iowait, steal и групп процессов |
| `incidents` | начало серии, открытие, закрытие и группы на момент открытия. Уникальный индекс разрешает только одну запись без `closed_at` |
| `analyses` | один результат на инцидент, полнота, причины неполноты, счётчики и причины исключений |
| `candidates` | нормализованные IP, числовые признаки и `weak_reason` для слабых совпадений |

Даты событий — UTC epoch в целых секундах. Состояние CPU, замер и смена состояния инцидента записываются атомарно. Разбор лога идёт вне транзакции. Результат и кандидаты сохраняются вместе. Если процесс остановился между записями, при запуске завершается только отсутствующий анализ открытого инцидента.

На этапе 2 `storage.retention_days` ограничивает срок хранения замеров и закрытых инцидентов с их анализами и IP. Открытая запись сохраняется. В следующих миграциях планируются `proposals`, `decisions`, `batches`, `bans`, `tg_updates` и `audit`. Для IP в бане срок будет отсчитываться от окончания бана.

## Настройки

- `/etc/stopparsers/config.toml` содержит секции `trigger`, `logs`, `detector`, `ban`, `whitelist`, `telegram`, `ai`, `ai.extra_headers`, `storage`.
- `/etc/stopparsers/secrets.env` (0600): `TELEGRAM_BOT_TOKEN`, `TELEGRAM_ADMIN_USER_ID`, `TELEGRAM_CHAT_ID`, `AI_API_KEY`.
- `presets/`: пути и форматы логов для nginx, FASTPANEL, ISPmanager, HestiaCP, aaPanel, Apache.

## Внешние интеграции

| Что | Как | Настройка |
|---|---|---|
| Telegram Bot API | HTTPS, `getUpdates` long polling, `sendMessage`, `editMessageReplyMarkup`, `answerCallbackQuery` | `telegram.api_base_url`, `url_template = "{base}/bot{token}/{method}"`, `http_proxy` |
| AI | OpenAI Chat Completions | `ai.base_url` (OpenRouter `https://openrouter.ai/api/v1`, polza.ai, Ollama), `model`, `http_proxy`, `extra_headers` |
| DNS | `socket.gethostbyaddr` / `getaddrinfo` с таймаутом | `whitelist.verify_search_bots` |
| Списки IP ботов | HTTPS JSON (OpenAI, DuckDuckGo и др.), кеш сутки | — |
| nftables | бинарник `nft` через `subprocess`, без shell | `ban.ports`, `ban.duration_days` |
| systemd | `stopparsers.service` (Type=simple), `stopparsers-restore.service` (oneshot, после network-pre) | — |

## Права

- Пользователь `stopparsers`, без root. Группа `adm` для чтения логов.
- `AmbientCapabilities=CAP_NET_ADMIN`, `CapabilityBoundingSet=CAP_NET_ADMIN`.
- `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, `ReadWritePaths=/var/lib/stopparsers`.

## Структура репозитория (целевая)

```text
AGENTS.md  README.md  README.ru.md  LICENSE  pyproject.toml
.ai/  src/stopparsers/  presets/  systemd/  packaging/{install,uninstall}.sh
examples/{config.toml,secrets.env.example}  tests/test_*.py (логи генерируются в тестах)
```
