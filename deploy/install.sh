#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
DRY_RUN=0
BIND_ADDRESS="127.0.0.1"
PORT="8080"
INSTALL_CAPTURE=0
SWITCH_INTERFACE=""
EDGE_INTERFACE=""
SWITCH_MAC=""
EDGE_MAC=""

usage() {
  printf 'Usage: %s [--dry-run] [--bind IP] [--port PORT] [--capture [--switch-interface NAME --edge-interface NAME]]\n' "$0"
  printf 'With --capture and no interface names, setup prompts for both physical links.\n'
  printf 'Default bind is loopback only; network profiles are never changed.\n'
}
while (($#)); do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --bind) (($# >= 2)) || { usage >&2; exit 2; }; BIND_ADDRESS="$2"; shift 2 ;;
    --port) (($# >= 2)) || { usage >&2; exit 2; }; PORT="$2"; shift 2 ;;
    --capture) INSTALL_CAPTURE=1; shift ;;
    --switch-interface) (($# >= 2)) || { usage >&2; exit 2; }; SWITCH_INTERFACE="$2"; shift 2 ;;
    --edge-interface) (($# >= 2)) || { usage >&2; exit 2; }; EDGE_INTERFACE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'Unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -n "$SWITCH_INTERFACE" || -n "$EDGE_INTERFACE" ]]; then
  ((INSTALL_CAPTURE)) || { echo 'Interface-name options require --capture.' >&2; exit 2; }
  [[ -n "$SWITCH_INTERFACE" && -n "$EDGE_INTERFACE" ]] || { echo 'Provide both --switch-interface and --edge-interface.' >&2; exit 2; }
  [[ "$SWITCH_INTERFACE" =~ ^[A-Za-z0-9_.-]{1,15}$ && "$EDGE_INTERFACE" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || {
    echo 'Interface names must be valid Linux names of at most 15 letters, digits, dots, underscores, or hyphens.' >&2; exit 2;
  }
  [[ "$SWITCH_INTERFACE" != "$EDGE_INTERFACE" ]] || { echo 'Switch-facing and device-side interfaces must be different.' >&2; exit 2; }
fi

valid_bind_address() {
  python3 - "$1" <<'PY'
import ipaddress
import sys
try:
    address = ipaddress.ip_address(sys.argv[1])
except ValueError:
    raise SystemExit(1)
raise SystemExit(0 if address.version == 4 and not address.is_unspecified else 1)
PY
}
command -v python3 >/dev/null 2>&1 || { echo 'python3 is required to validate the bind address.' >&2; exit 2; }
valid_bind_address "$BIND_ADDRESS" || {
  echo 'Bind address must be a specific IPv4 address (wildcard binds are prohibited).' >&2
  exit 2
}
[[ "$PORT" =~ ^[0-9]+$ ]] && ((PORT >= 1 && PORT <= 65535)) || { echo 'Port must be 1..65535.' >&2; exit 2; }
[[ -f "$ROOT/app.py" && -f "$ROOT/pni_capture.py" && -f "$ROOT/requirements.txt" && -f "$ROOT/deploy/pi-network-inspector.service" && -f "$ROOT/deploy/pni-capture.service" ]] || { echo 'Run this script from the complete project package.' >&2; exit 2; }
if ((INSTALL_CAPTURE)) && [[ ! -f "$ROOT/deploy/select_capture_interfaces.py" ]]; then
  echo 'Capture interface selection helper is missing from this project package.' >&2
  exit 2
fi

if ((DRY_RUN)); then
  printf 'DRY RUN — no files, packages, services, or network settings will be changed.\n'
  printf 'Would install Link Inspector under the legacy compatibility path /opt/pi-network-inspector.\n'
  printf 'Would create the restricted pni service account and install pinned Python dependencies.\n'
  printf 'Would install missing Debian-family OS dependencies with apt-get: python3-venv, iproute2, and ethtool when capture is enabled.\n'
  printf 'Would bind the dashboard to %s:%s.\n' "$BIND_ADDRESS" "$PORT"
  printf 'Would install and enable pi-network-inspector.service.\n'
  if ((INSTALL_CAPTURE)); then
    if [[ -n "$SWITCH_INTERFACE" ]]; then
      printf 'Would read and save each selected adapter permanent MAC, then enable pni-capture.service for switch-facing=%s and device-side=%s.\n' "$SWITCH_INTERFACE" "$EDGE_INTERFACE"
    else
      printf 'Would prompt you to select distinct switch-facing and device-side physical Ethernet interfaces, then read and save their permanent MACs.\n'
    fi
    printf 'Would capture only sanitized ingress metadata; raw frames would not be retained.\n'
  else
    printf 'Would leave pni-capture.service installed but disabled; no interface selection is needed.\n'
  fi
  printf 'Would not change NetworkManager, IP addresses, bridges, firewall, Wi-Fi, or routing/forwarding settings.\n'
  exit 0
fi

[[ "$(uname -s)" == Linux ]] || { echo 'Installation requires Raspberry Pi OS / Debian Linux.' >&2; exit 1; }
[[ "$(id -u)" == 0 ]] || { echo 'Run with sudo: sudo ./deploy/install.sh' >&2; exit 1; }
[[ -r /etc/os-release ]] || { echo 'Cannot identify Linux distribution.' >&2; exit 1; }
. /etc/os-release
[[ "${ID:-}" == debian || "${ID_LIKE:-}" == *debian* ]] || { echo 'This installer supports Debian-family systems only.' >&2; exit 1; }
[[ ! -e /opt/pi-network-inspector && ! -e /etc/pi-network-inspector.env && ! -e /etc/systemd/system/pi-network-inspector.service ]] || {
  echo 'An install already exists or would be overwritten. Uninstall it first; application data is preserved.' >&2; exit 1;
}
command -v python3 >/dev/null || { echo 'python3 is required; install it with the OS package manager first.' >&2; exit 1; }
OS_PACKAGES=()
python3 -m venv --help >/dev/null 2>&1 || OS_PACKAGES+=(python3-venv)
if ((INSTALL_CAPTURE)) && ! command -v ip >/dev/null 2>&1; then OS_PACKAGES+=(iproute2); fi
if ((INSTALL_CAPTURE)) && ! command -v ethtool >/dev/null 2>&1; then OS_PACKAGES+=(ethtool); fi
if ((${#OS_PACKAGES[@]})); then
  command -v apt-get >/dev/null 2>&1 || { echo 'apt-get is required to install missing Python venv/iproute2/ethtool dependencies.' >&2; exit 1; }
  printf 'Installing missing OS packages: %s\n' "${OS_PACKAGES[*]}"
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${OS_PACKAGES[@]}"
fi
python3 -m venv --help >/dev/null 2>&1 || { echo 'Python venv support is still unavailable after package setup.' >&2; exit 1; }
if ((INSTALL_CAPTURE)); then command -v ip >/dev/null || { echo 'iproute2 is still unavailable after package setup.' >&2; exit 1; }; fi
if ((INSTALL_CAPTURE)); then command -v ethtool >/dev/null || { echo 'ethtool is still unavailable after package setup.' >&2; exit 1; }; fi

if ((INSTALL_CAPTURE)); then
  if [[ -z "$SWITCH_INTERFACE" ]]; then
    selection="$(python3 "$ROOT/deploy/select_capture_interfaces.py")" || exit 1
    SWITCH_INTERFACE="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["switch0"])' <<<"$selection")"
    EDGE_INTERFACE="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["edge0"])' <<<"$selection")"
  else
    python3 "$ROOT/deploy/select_capture_interfaces.py" --validate \
      --switch-interface "$SWITCH_INTERFACE" --edge-interface "$EDGE_INTERFACE" >/dev/null || exit 1
  fi
  mac_mapping="$(python3 "$ROOT/deploy/select_capture_interfaces.py" --read-permanent-macs \
    --switch-interface "$SWITCH_INTERFACE" --edge-interface "$EDGE_INTERFACE")" || exit 1
  SWITCH_MAC="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["switch0"])' <<<"$mac_mapping")"
  EDGE_MAC="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["edge0"])' <<<"$mac_mapping")"
  printf 'Selected switch-facing %s (%s) and device-side %s (%s).\n' \
    "$SWITCH_INTERFACE" "$SWITCH_MAC" "$EDGE_INTERFACE" "$EDGE_MAC"
  if [[ -t 0 ]]; then
    read -r -p 'Confirm these interface roles? [y/N] ' confirmation
    [[ "$confirmation" =~ ^[Yy]$ ]] || { echo 'Capture setup cancelled.' >&2; exit 1; }
  fi
fi

id pni >/dev/null 2>&1 || useradd --system --home-dir /var/lib/pi-network-inspector --create-home --shell /usr/sbin/nologin pni
install -d -o root -g root -m 0755 /opt/pi-network-inspector
install -d -o pni -g pni -m 0700 /var/lib/pi-network-inspector
install -d -o pni -g pni -m 0750 /var/lib/pi-network-inspector/live
install -d -o root -g root -m 0755 /etc
cp "$ROOT/app.py" "$ROOT/pni_capture.py" "$ROOT/requirements.txt" /opt/pi-network-inspector/
cp -R "$ROOT/templates" "$ROOT/static" /opt/pi-network-inspector/
chown -R root:pni /opt/pi-network-inspector
chmod -R u=rwX,g=rX,o= /opt/pi-network-inspector
python3 -m venv /opt/pi-network-inspector/venv
/opt/pi-network-inspector/venv/bin/python -m pip install --upgrade pip
/opt/pi-network-inspector/venv/bin/pip install --requirement /opt/pi-network-inspector/requirements.txt

SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
WRITE_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
cat > /etc/pi-network-inspector.env <<EOF
PNI_BIND=$BIND_ADDRESS
PNI_PORT=$PORT
PNI_INSTANCE_DIR=/var/lib/pi-network-inspector
PNI_DB_PATH=/var/lib/pi-network-inspector/pni.sqlite3
PNI_LIVE_STATE_PATH=/var/lib/pi-network-inspector/live/state.json
PNI_RESET_PATH=/var/lib/pi-network-inspector/live/reset.request
PNI_SECRET_KEY=$SECRET_KEY
PNI_PASSWORD=$WRITE_PASSWORD
PNI_DEMO_MODE=0
EOF
if ((INSTALL_CAPTURE)); then
  cat > /etc/pi-network-inspector-capture.env <<EOF
PNI_SWITCH_MAC=$SWITCH_MAC
PNI_EDGE_MAC=$EDGE_MAC
PNI_LIVE_STATE_PATH=/var/lib/pi-network-inspector/live/state.json
PNI_RESET_PATH=/var/lib/pi-network-inspector/live/reset.request
EOF
  chown root:pni /etc/pi-network-inspector-capture.env
  chmod 0640 /etc/pi-network-inspector-capture.env
fi
chown root:pni /etc/pi-network-inspector.env
chmod 0640 /etc/pi-network-inspector.env
install -o root -g root -m 0644 "$ROOT/deploy/pi-network-inspector.service" /etc/systemd/system/pi-network-inspector.service
install -o root -g root -m 0644 "$ROOT/deploy/pni-capture.service" /etc/systemd/system/pni-capture.service
systemctl daemon-reload
systemctl enable --now pi-network-inspector.service
if ((INSTALL_CAPTURE)); then systemctl enable --now pni-capture.service; fi

printf '\nInstalled. The generated write password is stored in the root-protected environment file. Retrieve it when needed with sudo; it was not printed.\n'
printf 'Dashboard bind: http://%s:%s/\n' "$BIND_ADDRESS" "$PORT"
printf 'For laptop access, configure and verify the dedicated management interface first, then edit PNI_BIND in /etc/pi-network-inspector.env and restart the service.\n'
printf 'No bridge, network interface, firewall, forwarding, or Wi-Fi settings were changed.\n'
