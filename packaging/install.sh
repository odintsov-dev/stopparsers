#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Error: install.sh must be run as root." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
VENV_DIR="/opt/stopparsers/venv"
BIN_LINK="/usr/local/bin/stopparsers"
CONFIG_DIR="/etc/stopparsers"
STATE_DIR="/var/lib/stopparsers"

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 is required (3.12+)." >&2
  exit 1
fi

if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)'; then
  echo "Error: Python 3.12 or newer is required." >&2
  exit 1
fi

if ! command -v nft >/dev/null 2>&1; then
  echo "Error: nft (nftables) is required." >&2
  exit 1
fi

if ! id -u stopparsers >/dev/null 2>&1; then
  useradd --system --home-dir "${STATE_DIR}" --shell /usr/sbin/nologin stopparsers
fi

if getent group adm >/dev/null 2>&1; then
  usermod -aG adm stopparsers
fi

install -d -m 0750 -o root -g stopparsers "${CONFIG_DIR}"
install -d -m 0750 -o stopparsers -g stopparsers "${STATE_DIR}"

python3 -m venv "${VENV_DIR}"
"${VENV_DIR}/bin/pip" install --no-deps "${REPO_DIR}"
ln -sf "${VENV_DIR}/bin/stopparsers" "${BIN_LINK}"

if [[ ! -f "${CONFIG_DIR}/config.toml" ]]; then
  install -m 0640 -o root -g stopparsers "${REPO_DIR}/examples/config.toml" "${CONFIG_DIR}/config.toml"
fi

if [[ ! -f "${CONFIG_DIR}/secrets.env" ]]; then
  install -m 0600 -o stopparsers -g stopparsers "${REPO_DIR}/examples/secrets.env.example" "${CONFIG_DIR}/secrets.env"
fi

install -m 0644 "${REPO_DIR}/systemd/stopparsers.service" /etc/systemd/system/stopparsers.service
install -m 0644 "${REPO_DIR}/systemd/stopparsers-restore.service" /etc/systemd/system/stopparsers-restore.service

systemctl daemon-reload
systemctl enable stopparsers-restore.service

cat <<'EOF'
stopparsers installed successfully.

Next steps:
1. Edit /etc/stopparsers/config.toml (set site_name, timezone, logs.access_log; see presets/).
2. Edit /etc/stopparsers/secrets.env (set TELEGRAM_BOT_TOKEN, TELEGRAM_ADMIN_USER_ID, TELEGRAM_CHAT_ID).
3. Verify setup:
   sudo -u stopparsers stopparsers check
4. Start the service:
   systemctl enable --now stopparsers.service
EOF
