#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
DRY_RUN=0
INSTALL_CAPTURE=0
SWITCH_MAC=""
EDGE_MAC=""

usage() {
  printf 'Usage: sudo bash %s --capture --switch-mac MAC --edge-mac MAC [--dry-run]\n' "$0"
  printf 'Updates the existing dashboard code and enables passive capture; never changes network configuration.\n'
}

while (($#)); do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --capture) INSTALL_CAPTURE=1; shift ;;
    --switch-mac) (($# >= 2)) || { usage >&2; exit 2; }; SWITCH_MAC="$2"; shift 2 ;;
    --edge-mac) (($# >= 2)) || { usage >&2; exit 2; }; EDGE_MAC="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'Unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

((INSTALL_CAPTURE)) || { echo '--capture is required to enable the passive discovery service.' >&2; exit 2; }
[[ "$SWITCH_MAC" =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ && "$EDGE_MAC" =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]] || {
  echo '--capture requires valid --switch-mac and --edge-mac permanent MAC addresses.' >&2; exit 2;
}
[[ "${SWITCH_MAC,,}" != "${EDGE_MAC,,}" ]] || { echo 'Capture interface MACs must be different.' >&2; exit 2; }
[[ -f "$ROOT/app.py" && -f "$ROOT/pni_capture.py" && -f "$ROOT/deploy/pni-capture.service" && -d "$ROOT/templates" && -d "$ROOT/static" ]] || {
  echo 'Run this script from the complete extracted project package.' >&2; exit 2;
}

if ((DRY_RUN)); then
  printf 'DRY RUN — no files, services, or network settings will be changed.\n'
  printf 'Would back up existing application code and capture unit under /var/backups/pi-network-inspector/.\n'
  printf 'Would update app.py, pni_capture.py, templates, and static assets while preserving the existing environment file, virtualenv, and database.\n'
  printf 'Would configure switch=%s and edge=%s in a separate restricted capture environment file.\n' "$SWITCH_MAC" "$EDGE_MAC"
  printf 'Would create /var/lib/pi-network-inspector/live owned by pni before starting capture.\n'
  printf 'Would restart pi-network-inspector.service and enable pni-capture.service.\n'
  printf 'This script will not change NetworkManager, IP addresses, routes, bridges, firewall, or forwarding.\n'
  exit 0
fi

[[ "$(uname -s)" == Linux ]] || { echo 'Upgrade requires Linux.' >&2; exit 1; }
[[ "$(id -u)" == 0 ]] || { echo 'Run from the Pi terminal with sudo: sudo bash deploy/upgrade_capture.sh --capture --switch-mac MAC --edge-mac MAC' >&2; exit 1; }
APP_DIR=/opt/pi-network-inspector
APP_ENV=/etc/pi-network-inspector.env
CAPTURE_ENV=/etc/pi-network-inspector-capture.env
APP_UNIT=pi-network-inspector.service
CAPTURE_UNIT=pni-capture.service
STATE_DEFAULT=/var/lib/pi-network-inspector/live/state.json
RESET_DEFAULT=/var/lib/pi-network-inspector/live/reset.request

[[ -d "$APP_DIR" && -x "$APP_DIR/venv/bin/python" && -f "$APP_ENV" ]] || {
  echo 'Existing Link Inspector installation (legacy pi-network-inspector paths) not found; use deploy/install.sh only for a fresh install.' >&2; exit 1;
}
id pni >/dev/null 2>&1 || { echo 'The existing pni service account is missing.' >&2; exit 1; }
systemctl is-active --quiet "$APP_UNIT" || { echo 'The existing dashboard service must be active before upgrade.' >&2; exit 1; }

read_app_setting() {
  local key="$1"
  python3 - "$APP_ENV" "$key" <<'PY'
import sys
path, key = sys.argv[1:]
values = []
with open(path, encoding="utf-8") as handle:
    for line in handle:
        line = line.rstrip("\r\n")
        if line.startswith(key + "="):
            values.append(line[len(key) + 1:])
if len(values) > 1:
    raise SystemExit(f"duplicate {key} in application environment")
print(values[0] if values else "")
PY
}

LIVE_STATE_PATH="$(read_app_setting PNI_LIVE_STATE_PATH)"
RESET_PATH="$(read_app_setting PNI_RESET_PATH)"
LIVE_STATE_PATH="${LIVE_STATE_PATH:-$STATE_DEFAULT}"
RESET_PATH="${RESET_PATH:-$RESET_DEFAULT}"
for path in "$LIVE_STATE_PATH" "$RESET_PATH"; do
  [[ "$path" =~ ^/var/lib/pi-network-inspector/live/[A-Za-z0-9._/-]+$ && "$path" != *..* ]] || {
    echo 'Configured live-state paths must remain under /var/lib/pi-network-inspector/live/.' >&2; exit 1;
  }
done

if [[ -e "$CAPTURE_ENV" ]]; then
  python3 - "$CAPTURE_ENV" "$SWITCH_MAC" "$EDGE_MAC" "$LIVE_STATE_PATH" "$RESET_PATH" <<'PY'
import sys
path, switch_mac, edge_mac, state_path, reset_path = sys.argv[1:]
expected = {
    "PNI_SWITCH_MAC": switch_mac,
    "PNI_EDGE_MAC": edge_mac,
    "PNI_LIVE_STATE_PATH": state_path,
    "PNI_RESET_PATH": reset_path,
}
values = {}
with open(path, encoding="utf-8") as handle:
    for line in handle:
        line = line.rstrip("\r\n")
        if not line or line.lstrip().startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if sep and key in expected:
            values.setdefault(key, []).append(value)
if any(values.get(key) != [value] for key, value in expected.items()):
    raise SystemExit("Existing capture environment does not match the requested MAC/path mapping; inspect it manually, then rerun.")
PY
else
  CAPTURE_ENV_TMP="$(mktemp /etc/.pi-network-inspector-capture.env.XXXXXX)"
  trap 'rm -f "${CAPTURE_ENV_TMP:-}"' EXIT
  printf 'PNI_SWITCH_MAC=%s\nPNI_EDGE_MAC=%s\nPNI_LIVE_STATE_PATH=%s\nPNI_RESET_PATH=%s\n' \
    "$SWITCH_MAC" "$EDGE_MAC" "$LIVE_STATE_PATH" "$RESET_PATH" > "$CAPTURE_ENV_TMP"
  chown root:pni "$CAPTURE_ENV_TMP"
  chmod 0640 "$CAPTURE_ENV_TMP"
fi

BACKUP_ROOT=/var/backups/pi-network-inspector
BACKUP_DIR="$BACKUP_ROOT/capture-upgrade-$(date -u +%Y%m%dT%H%M%SZ)"
install -d -o root -g root -m 0700 "$BACKUP_DIR"
for name in app.py pni_capture.py templates static; do
  if [[ -e "$APP_DIR/$name" ]]; then cp -a "$APP_DIR/$name" "$BACKUP_DIR/"; fi
done
if [[ -e "/etc/systemd/system/$CAPTURE_UNIT" ]]; then
  cp -a "/etc/systemd/system/$CAPTURE_UNIT" "$BACKUP_DIR/"
fi

install -o root -g pni -m 0640 "$ROOT/app.py" "$APP_DIR/app.py"
install -o root -g pni -m 0640 "$ROOT/pni_capture.py" "$APP_DIR/pni_capture.py"
install -d -o root -g pni -m 0750 "$APP_DIR/templates" "$APP_DIR/static"
install -d -o pni -g pni -m 0750 /var/lib/pi-network-inspector/live
cp -R "$ROOT/templates/." "$APP_DIR/templates/"
cp -R "$ROOT/static/." "$APP_DIR/static/"
chown -R root:pni "$APP_DIR/templates" "$APP_DIR/static"
find "$APP_DIR/templates" "$APP_DIR/static" -type d -exec chmod 0750 {} +
find "$APP_DIR/templates" "$APP_DIR/static" -type f -exec chmod 0640 {} +
if [[ ! -e "$CAPTURE_ENV" ]]; then
  install -o root -g pni -m 0640 "$CAPTURE_ENV_TMP" "$CAPTURE_ENV"
  rm -f "$CAPTURE_ENV_TMP"
  CAPTURE_ENV_TMP=""
fi
install -o root -g root -m 0644 "$ROOT/deploy/pni-capture.service" "/etc/systemd/system/$CAPTURE_UNIT"
systemctl daemon-reload
systemctl restart "$APP_UNIT"
systemctl reset-failed "$CAPTURE_UNIT" 2>/dev/null || true
systemctl enable --now "$CAPTURE_UNIT"

systemctl is-active --quiet "$APP_UNIT" || { echo 'Dashboard did not become active after restart.' >&2; exit 1; }
systemctl is-active --quiet "$CAPTURE_UNIT" || { echo 'Capture service did not become active; inspect journalctl -u pni-capture.' >&2; exit 1; }
python3 - "$LIVE_STATE_PATH" "$SWITCH_MAC" "$EDGE_MAC" <<'PY'
import json
import sys
path, switch_mac, edge_mac = sys.argv[1:]
with open(path, encoding="utf-8") as handle:
    state = json.load(handle)
capture = state.get("capture", {})
interfaces = capture.get("interfaces", {})
if capture.get("ready") is not True or not interfaces.get("switch0") or not interfaces.get("edge0") or interfaces["switch0"] == interfaces["edge0"]:
    raise SystemExit("Capture state is not ready with two distinct interfaces; inspect the pni-capture journal.")
PY
python3 - <<'PY'
from urllib.request import urlopen
with urlopen("http://127.0.0.1:8080/api/status", timeout=3) as response:
    if response.status != 200:
        raise SystemExit(f"Dashboard HTTP smoke check failed (status {response.status}).")
PY
HTTP_CODE=200

printf 'Upgrade verified: dashboard HTTP %s; capture service active.\n' "$HTTP_CODE"
printf 'Backup retained at %s\n' "$BACKUP_DIR"
printf 'No network settings were changed; bridge activation was not attempted.\n'
