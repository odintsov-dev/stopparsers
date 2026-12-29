# stopparsers

stopparsers protects WooCommerce stores on Linux servers from distributed catalog filter-scraping waves.
When server CPU stays elevated, it scans the access log for that window, filters out verified search/AI crawlers and whitelisted networks, and sends an interactive report to Telegram.
**IPs are only banned after explicit owner confirmation ("Yes")** — using `nftables` (`inet stopparsers` table) with automatic kernel-level expiration (7 days by default) and reboot persistence.

Русская версия: [README.ru.md](README.ru.md).

## How It Works

1. **CPU trigger:** Reads `/proc/stat` every 60 seconds. Strictly `> 75%` busy CPU for 15 consecutive minutes opens an incident.
2. **Log analysis:** Streams `access.log` (including rotated `.1` and `.gz` files) only for the incident window. Identifies IPs enumerating catalog filters (e.g., `?filter_*`, `?query_type_*`, `swoof`, `jsf`).
3. **Exclusions & bot verification:** Excludes whitelisted CIDRs, server/special networks, and verified crawlers (Googlebot, YandexBot, Bingbot, Applebot via rDNS + forward DNS; OpenAI and DuckDuckGo via official IP lists). Spoofed crawler User-Agents are flagged.
4. **Telegram approval:** Sends a summary with **Yes, N** / **No** / **Show IP** buttons. No answer within 30 minutes, "No", or Telegram downtime results in zero bans.
5. **nftables enforcement:** On "Yes", applies the batch to `inet stopparsers` (`prerouting` hook, TCP 80/443 and UDP 443) with `flags timeout`. On reboot, `stopparsers-restore.service` restores remaining TTLs.
6. **Recovery:** When CPU stays `< 65%` for 5 minutes, the incident closes, pending buttons are cleared, and a closing message is sent.

## Requirements

- Ubuntu 24.04 / Debian Linux (systemd, `nftables`, `/proc`)
- Python 3.12+ (standard library only, zero runtime dependencies)
- Direct client IPs in `access.log` (sites behind Cloudflare or a reverse proxy without real client IP are **not** supported for nftables bans)

## Installation

```bash
git clone https://github.com/odintsov-dev/stopparsers.git
cd stopparsers
sudo bash packaging/install.sh
```

Configure `/etc/stopparsers/config.toml` (see [presets/](presets/) for nginx, FASTPANEL, ISPmanager, HestiaCP, aaPanel, and Apache) and `/etc/stopparsers/secrets.env` (`chmod 0600`):

```env
TELEGRAM_BOT_TOKEN=123456:ABC...
TELEGRAM_ADMIN_USER_ID=123456789
TELEGRAM_CHAT_ID=123456789
```

Verify the setup (checks config, secrets, log format, proxy/Cloudflare IPs, `nft`, and Telegram `getMe`):

```bash
sudo -u stopparsers stopparsers check
```

Send a test alert without banning anything, then enable the service:

```bash
sudo -u stopparsers stopparsers test-alert
sudo systemctl enable --now stopparsers.service
```

To uninstall (`--purge` also removes `/etc/stopparsers`, `/var/lib/stopparsers`, and the `stopparsers` user):

```bash
sudo bash packaging/uninstall.sh
```

## CLI Commands

| Command | Description |
|---|---|
| `stopparsers check` | Validate config, secrets, log format, proxy setup, `nft`, and Telegram |
| `stopparsers analyze --last 15m` | Offline log analysis for a window (`--from`/`--to`, `--json`, `--show-weak`, `--asn-db`) |
| `stopparsers test-alert` | Send a test message to Telegram (never bans) |
| `stopparsers run` | Run the foreground CPU/Telegram/nftables daemon |
| `stopparsers status` | Show active incident, active bans count, and pending proposals |
| `stopparsers bans` | List active bans (`--json` supported) |
| `stopparsers unban <ip>` | Remove one IP from `nftables` and SQLite |
| `stopparsers unban-batch <id>` | Remove all IPs from a ban batch |
| `stopparsers flush` | Clear all active bans from `nftables` and SQLite |
| `stopparsers restore` | Restore active bans into `nftables` with remaining TTL |

## Telegram Commands

- `/status` — current incident, active bans, pending proposals
- `/bans` — list active bans
- `/unban <ip>` — unban a single IP
- `/unban_batch <id>` — unban an entire batch
- `/test` — check bot responsiveness

## Optional Features

- **Offline ASN lookup (`[asn]`):** Set `asn.db_path` in `config.toml` (or pass `--asn-db` to `analyze`) to an IPtoASN TSV/gzip or CIDR CSV/TSV file to show top candidate ASNs in reports without network requests.
- **AI commentary (`[ai]`):** Disabled by default. Set `ai.enabled = true`, `ai.base_url`, `ai.model` (and `AI_API_KEY` in `secrets.env` if required) to append a short advisory comment from any OpenAI-compatible Chat Completions API. It receives an anonymized summary by default and never affects ban candidates or buttons.

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest
python -m ruff check . && python -m ruff format --check .
```
