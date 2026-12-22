#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
DRY_RUN=0
BIND_ADDRESS="127.0.0.1"
PORT="8080"
INSTALL_CAPTURE=0
SWITCH_MAC=""
EDGE_MAC=""

usage() {
  printf 'Usage: %s [--dry-run] [--bind IP] [--port PORT] [--capture --switch-mac MAC --edge-mac MAC]\n' "$0"
  printf 'Default bind is loopback only; network profiles are never changed.\n'
}
while (($#)); do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --bind) (($# >= 2)) || { usage >&2; exit 2; }; BIND_ADDRESS="$2"; shift 2 ;;
    --port) (($# >= 2)) || { usage >&2; exit 2; }; PORT="$2"; shift 2 ;;
    --capture) INSTALL_CAPTURE=1; shift ;;
    --switch-mac) (($# >= 2)) || { usage >&2; exit 2; }; SWITCH_MAC="$2"; shift 2 ;;
    --edge-mac) (($# >= 2)) || { usage >&2; exit 2; }; EDGE_MAC="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'Unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

if ((INSTALL_CAPTURE)); then
  [[ "$SWITCH_MAC" =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ && "$EDGE_MAC" =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]] || {
    echo '--capture requires valid --switch-mac and --edge-mac permanent MAC addresses.' >&2; exit 2;
  }
  [[ "${SWITCH_MAC,,}" != "${EDGE_MAC,,}" ]] || { echo 'Capture interface MACs must be different.' >&2; exit 2; }
elif [[ -n "$SWITCH_MAC" || -n "$EDGE_MAC" ]]; then
  echo 'Both MAC options require --capture.' >&2; exit 2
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

if ((DRY_RUN)); then
  printf 'DRY RUN — no files, packages, services, or network settings will be changed.\n'
  printf 'Would install Link Inspector under the legacy compatibility path /opt/pi-network-inspector.\n'
  printf 'Would create the restricted pni service account and install pinned Python dependencies.\n'
  printf 'Would install missing Debian-family OS dependencies with apt-get: python3-venv and ethtool when capture is enabled.\n'
  printf 'Would bind the dashboard to %s:%s.\n' "$BIND_ADDRESS" "$PORT"
  printf 'Would install and enable pi-network-inspector.service.\n'
  if ((INSTALL_CAPTURE)); then
    printf 'Would install and enable pni-capture.service using switch=%s and edge=%s.\n' "$SWITCH_MAC" "$EDGE_MAC"
    printf 'Would capture only sanitized ingress metadata; raw frames would not be retained.\n'
  else
    printf 'Would leave pni-capture.service installed but disabled until permanent MAC roles are supplied.\n'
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
if ((INSTALL_CAPTURE)) && ! command -v ethtool >/dev/null 2>&1; then OS_PACKAGES+=(ethtool); fi
if ((${#OS_PACKAGES[@]})); then
  command -v apt-get >/dev/null 2>&1 || { echo 'apt-get is required to install missing Python venv/ethtool dependencies.' >&2; exit 1; }
  printf 'Installing missing OS packages: %s\n' "${OS_PACKAGES[*]}"
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${OS_PACKAGES[@]}"
fi
python3 -m venv --help >/dev/null 2>&1 || { echo 'Python venv support is still unavailable after package setup.' >&2; exit 1; }
if ((INSTALL_CAPTURE)); then command -v ethtool >/dev/null || { echo 'ethtool is still unavailable after package setup.' >&2; exit 1; }; fi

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
