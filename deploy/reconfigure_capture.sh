#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
DRY_RUN=0
SWITCH_INTERFACE=""
EDGE_INTERFACE=""

usage() {
  printf 'Usage: sudo bash %s [--switch-interface NAME --edge-interface NAME] [--dry-run]\n' "$0"
  printf 'Select replacement adapters, save their permanent MACs, and restart passive capture only.\n'
}

while (($#)); do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --switch-interface) (($# >= 2)) || { usage >&2; exit 2; }; SWITCH_INTERFACE="$2"; shift 2 ;;
    --edge-interface) (($# >= 2)) || { usage >&2; exit 2; }; EDGE_INTERFACE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'Unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -n "$SWITCH_INTERFACE" || -n "$EDGE_INTERFACE" ]]; then
  [[ -n "$SWITCH_INTERFACE" && -n "$EDGE_INTERFACE" ]] || { echo 'Provide both --switch-interface and --edge-interface.' >&2; exit 2; }
  [[ "$SWITCH_INTERFACE" =~ ^[A-Za-z0-9_.-]{1,15}$ && "$EDGE_INTERFACE" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || {
    echo 'Interface names must be valid Linux names of at most 15 letters, digits, dots, underscores, or hyphens.' >&2; exit 2;
  }
  [[ "$SWITCH_INTERFACE" != "$EDGE_INTERFACE" ]] || { echo 'Switch-facing and device-side interfaces must be different.' >&2; exit 2; }
fi
[[ -f "$ROOT/deploy/select_capture_interfaces.py" ]] || { echo 'Capture interface selection helper is missing.' >&2; exit 2; }

if ((DRY_RUN)); then
  printf 'DRY RUN — no files, services, or network settings will be changed.\n'
  if [[ -n "$SWITCH_INTERFACE" ]]; then
    printf 'Would read permanent MACs for switch-facing=%s and device-side=%s.\n' "$SWITCH_INTERFACE" "$EDGE_INTERFACE"
  else
    printf 'Would prompt you to select the replacement switch-facing and device-side interfaces, then read their permanent MACs.\n'
  fi
  printf 'Would back up /etc/pi-network-inspector-capture.env and update only its role MAC mappings.\n'
  printf 'Would restart and verify pni-capture.service; dashboard and network settings would remain untouched.\n'
  exit 0
fi

[[ "$(uname -s)" == Linux ]] || { echo 'Reconfiguration requires Linux.' >&2; exit 1; }
[[ "$(id -u)" == 0 ]] || { echo 'Run from the Pi terminal with sudo: sudo bash deploy/reconfigure_capture.sh' >&2; exit 1; }
CAPTURE_ENV=/etc/pi-network-inspector-capture.env
CAPTURE_UNIT=pni-capture.service
STATE_DEFAULT=/var/lib/pi-network-inspector/live/state.json
RESET_DEFAULT=/var/lib/pi-network-inspector/live/reset.request
[[ -f "$CAPTURE_ENV" ]] || { echo 'Capture is not installed; run deploy/install.sh --capture first.' >&2; exit 1; }
id pni >/dev/null 2>&1 || { echo 'The pni service account is missing.' >&2; exit 1; }
command -v ip >/dev/null 2>&1 || { echo 'iproute2 is required for safe interface selection.' >&2; exit 1; }
command -v ethtool >/dev/null 2>&1 || { echo 'ethtool is required to read permanent adapter MACs.' >&2; exit 1; }

if [[ -z "$SWITCH_INTERFACE" ]]; then
  selection="$(python3 "$ROOT/deploy/select_capture_interfaces.py")" || exit 1
  SWITCH_INTERFACE="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["switch0"])' <<<"$selection")"
  EDGE_INTERFACE="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["edge0"])' <<<"$selection")"
fi

read_setting() {
  python3 - "$CAPTURE_ENV" "$1" <<'PY'
import sys
path, key = sys.argv[1:]
values = []
with open(path, encoding="utf-8") as handle:
    for line in handle:
        line = line.rstrip("\r\n")
        if line.startswith(key + "="):
            values.append(line[len(key) + 1:])
if len(values) > 1:
    raise SystemExit(f"duplicate {key} in capture environment")
print(values[0] if values else "")
PY
}

STATE_PATH="$(read_setting PNI_LIVE_STATE_PATH)"
RESET_PATH="$(read_setting PNI_RESET_PATH)"
STATE_PATH="${STATE_PATH:-$STATE_DEFAULT}"
RESET_PATH="${RESET_PATH:-$RESET_DEFAULT}"
for path in "$STATE_PATH" "$RESET_PATH"; do
  [[ "$path" =~ ^/var/lib/pi-network-inspector/live/[A-Za-z0-9._/-]+$ && "$path" != *..* ]] || {
    echo 'Configured live-state paths must remain under /var/lib/pi-network-inspector/live/.' >&2; exit 1;
  }
done

CAPTURE_ENV_TMP="$(mktemp /etc/.pi-network-inspector-capture.env.XXXXXX)"
trap 'rm -f "${CAPTURE_ENV_TMP:-}"' EXIT
mac_mapping="$(python3 "$ROOT/deploy/select_capture_interfaces.py" \
  --write-environment "$CAPTURE_ENV_TMP" --source-environment "$CAPTURE_ENV" \
  --switch-interface "$SWITCH_INTERFACE" --edge-interface "$EDGE_INTERFACE" \
  --state-path "$STATE_PATH" --reset-path "$RESET_PATH")" || exit 1
SWITCH_MAC="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["switch0"])' <<<"$mac_mapping")"
EDGE_MAC="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["edge0"])' <<<"$mac_mapping")"
printf 'Selected switch-facing %s (%s) and device-side %s (%s).\n' \
  "$SWITCH_INTERFACE" "$SWITCH_MAC" "$EDGE_INTERFACE" "$EDGE_MAC"
if [[ -t 0 ]]; then
  read -r -p 'Save these permanent MAC mappings and restart capture? [y/N] ' confirmation
  [[ "$confirmation" =~ ^[Yy]$ ]] || { echo 'Capture reconfiguration cancelled.' >&2; exit 1; }
fi

BACKUP_ROOT=/var/backups/pi-network-inspector
install -d -o root -g root -m 0700 "$BACKUP_ROOT"
BACKUP_DIR="$(mktemp -d "$BACKUP_ROOT/capture-reconfigure-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")"
cp -a "$CAPTURE_ENV" "$BACKUP_DIR/"
chown root:pni "$CAPTURE_ENV_TMP"
chmod 0640 "$CAPTURE_ENV_TMP"
mv -f "$CAPTURE_ENV_TMP" "$CAPTURE_ENV"
CAPTURE_ENV_TMP=""
systemctl restart "$CAPTURE_UNIT"
systemctl is-active --quiet "$CAPTURE_UNIT" || { echo 'Capture service did not become active; inspect journalctl -u pni-capture.' >&2; exit 1; }
python3 - "$STATE_PATH" "$SWITCH_INTERFACE" "$EDGE_INTERFACE" <<'PY'
import json
import sys
path, switch_interface, edge_interface = sys.argv[1:]
with open(path, encoding="utf-8") as handle:
    state = json.load(handle)
capture = state.get("capture", {})
interfaces = capture.get("interfaces", {})
if capture.get("ready") is not True or interfaces.get("switch0") != switch_interface or interfaces.get("edge0") != edge_interface:
    raise SystemExit("Capture state does not match the selected interfaces; inspect the pni-capture journal.")
PY
printf 'Capture interface MAC mappings updated and verified.\n'
printf 'Backup retained at %s\n' "$BACKUP_DIR"
printf 'No dashboard, bridge, NetworkManager, IP, route, firewall, or forwarding settings were changed.\n'
