# stopparsers

stopparsers защищает магазины WooCommerce на Linux-серверах от распределённого перебора фильтров каталога.
Когда CPU сервера долго держится выше порога, служба читает `access.log` за это окно, исключает подтверждённых поисковых/AI-ботов и белый список и отправляет отчёт в Telegram.
**Баны применяются только после подтверждения владельца («Да»)** — через `nftables` (таблица `inet stopparsers`) со сроком 7 дней на уровне ядра и восстановлением после перезагрузки.

English version: [README.md](README.md).

## Как это работает

1. **Триггер по CPU:** каждые 60 секунд читает `/proc/stat`. При загрузке строго `> 75%` в течение 15 полных минут подряд открывается инцидент.
2. **Анализ лога:** потоково читает `access.log` (включая ротации `.1` и `.gz`) только за окно инцидента. Находит IP, перебирающие фильтры каталога (`?filter_*`, `?query_type_*`, `swoof`, `jsf` и др.).
3. **Исключения и проверка ботов:** исключает белый список, адреса сервера/служебные сети и подтверждённых ботов (Googlebot, YandexBot, Bingbot, Applebot через rDNS + прямой DNS; OpenAI и DuckDuckGo по официальным спискам IP). Поддельные User-Agent отмечаются в отчёте.
4. **Подтверждение в Telegram:** отправляет сводку с кнопками **Да, N** / **Нет** / **Показать IP**. При нажатии «Нет», молчании 30 минут или недоступности Telegram баны не добавляются.
5. **Блокировка в nftables:** по «Да» добавляет партию в `inet stopparsers` (хук `prerouting`, TCP 80/443 и UDP 443) с `flags timeout`. После перезагрузки `stopparsers-restore.service` восстанавливает остаток срока.
6. **Восстановление:** при CPU `< 65%` в течение 5 минут инцидент закрывается, старые кнопки снимаются, приходит одно уведомление.

## Требования

- Ubuntu 24.04 / Debian Linux (systemd, `nftables`, `/proc`)
- Python 3.12+ (только стандартная библиотека, без внешних зависимостей в рантайме)
- Прямые IP клиентов в `access.log` (сайты за Cloudflare или обратным прокси без реального IP клиента **не поддерживаются** для банов в nftables)

## Установка

```bash
git clone https://github.com/odintsov-dev/stopparsers.git
cd stopparsers
sudo bash packaging/install.sh
```

Настройте `/etc/stopparsers/config.toml` (готовые фрагменты `[logs]` для nginx, FASTPANEL, ISPmanager, HestiaCP, aaPanel и Apache см. в [presets/](presets/)) и `/etc/stopparsers/secrets.env` (права `0600`):

```env
TELEGRAM_BOT_TOKEN=123456:ABC...
TELEGRAM_ADMIN_USER_ID=123456789
TELEGRAM_CHAT_ID=123456789
```

Проверьте конфигурацию, права, формат лога, отсутствие прокси/Cloudflare, наличие `nft` и связь с Telegram:

```bash
sudo -u stopparsers stopparsers check
```

Отправьте тестовое сообщение (без бана) и запустите службу:

```bash
sudo -u stopparsers stopparsers test-alert
sudo systemctl enable --now stopparsers.service
```

Удаление (`--purge` также удалит `/etc/stopparsers`, `/var/lib/stopparsers` и пользователя `stopparsers`):

```bash
sudo bash packaging/uninstall.sh
```

## Команды CLI

| Команда | Назначение |
|---|---|
| `stopparsers check` | Проверка конфига, секретов, формата лога, прокси, `nft` и Telegram |
| `stopparsers analyze --last 15m` | Ручной разбор лога за окно (`--from`/`--to`, `--json`, `--show-weak`, `--asn-db`) |
| `stopparsers test-alert` | Отправка тестового сообщения в Telegram (без бана) |
| `stopparsers run` | Запуск мониторинга CPU, Telegram и nftables |
| `stopparsers status` | Текущий инцидент, число активных банов и ожидающих решений |
| `stopparsers bans` | Список активных банов (поддерживает `--json`) |
| `stopparsers unban <ip>` | Снять бан с одного IP в `nftables` и SQLite |
| `stopparsers unban-batch <id>` | Снять бан со всей партии |
| `stopparsers flush` | Очистить все активные баны в `nftables` и SQLite |
| `stopparsers restore` | Восстановить активные баны в `nftables` с остатком срока |

## Команды в Telegram

- `/status` — текущий инцидент, активные баны, ожидающие подтверждения
- `/bans` — список активных банов
- `/unban <ip>` — разбанить один IP
- `/unban_batch <id>` — разбанить партию
- `/test` — проверить работу бота

## Необязательные функции

- **Офлайн ASN (`[asn]`):** укажите путь `asn.db_path` в `config.toml` (или флаг `--asn-db` для `analyze`) к файлу IPtoASN TSV/gzip или CIDR CSV/TSV, чтобы видеть сводку по ASN кандидатов в отчётах без запросов в сеть.
- **Комментарий AI (`[ai]`):** выключен по умолчанию. При `ai.enabled = true` и настроенных `ai.base_url`, `ai.model` (и `AI_API_KEY` в `secrets.env`) добавляет короткий комментарий через любой OpenAI-совместимый API. На вход подаётся обезличенная сводка, на состав партии и кнопки AI не влияет.

## Разработка

```bash
python -m pip install -e ".[dev]"
python -m pytest
python -m ruff check . && python -m ruff format --check .
```
