# stopparsers

Служба для Linux-серверов с WooCommerce: ловит длительный всплеск CPU, находит в access.log IP, перебирающие фильтры каталога, и после подтверждения владельца в Telegram банит их в nftables на 7 дней.

**Стек:** Python 3.12+, только стандартная библиотека · SQLite · systemd · nftables (`nft`) · Telegram Bot API (long polling) · необязательный AI через API, совместимый с OpenAI (OpenRouter, polza.ai, Ollama). Целевая ОС: Ubuntu 24.04.

**Статус:** этап 2 из 5 — работают `analyze` и `run` (инциденты CPU в журнале и SQLite). Telegram и бан пока не подключены. План этапов — в `.ai/TODO.md`.

```bash
python -m pip install -e ".[dev]"        # установка для разработки
python -m pytest                         # тесты
python -m ruff check . && python -m ruff format --check .
python -m stopparsers analyze --last 15m --config examples/config.toml   # разбор лога без бана
python -m stopparsers run --config /etc/stopparsers/config.toml         # мониторинг на Linux
```

| Файл | Когда читать |
|---|---|
| [.ai/RULES.md](.ai/RULES.md) | всегда, перед написанием кода |
| [.ai/TODO.md](.ai/TODO.md) | в начале каждой сессии |
| [.ai/PROJECT_CONTEXT.md](.ai/PROJECT_CONTEXT.md) | при первом знакомстве |
| [.ai/ARCHITECTURE.md](.ai/ARCHITECTURE.md) | перед структурными изменениями |
| [.ai/DECISIONS.md](.ai/DECISIONS.md) | перед спорными решениями |
