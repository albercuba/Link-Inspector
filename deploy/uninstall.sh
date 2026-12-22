#!/usr/bin/env bash
set -euo pipefail
PURGE_DATA=0
ASSUME_YES=0
for arg in "$@"; do
  case "$arg" in
    --purge-data) PURGE_DATA=1 ;;
    --yes|-y) ASSUME_YES=1 ;;
    -h|--help) printf 'Usage: sudo %s [--yes] [--purge-data]\n' "$0"; exit 0 ;;
    *) printf 'Unknown option: %s\n' "$arg" >&2; exit 2 ;;
  esac
done
[[ "$(uname -s)" == Linux && "$(id -u)" == 0 ]] || { echo 'Run on the Pi as root (sudo).' >&2; exit 1; }
if ((ASSUME_YES == 0)); then
  if [[ ! -t 0 ]]; then echo 'Non-interactive uninstall requires --yes.' >&2; exit 2; fi
  read -r -p 'Remove the Link Inspector service and application? [y/N] ' answer
  [[ "$answer" == y || "$answer" == Y || "$answer" == yes || "$answer" == YES ]] || { echo 'Cancelled.'; exit 0; }
fi
systemctl disable --now pi-network-inspector.service 2>/dev/null || true
systemctl disable --now pni-capture.service 2>/dev/null || true
rm -f /etc/systemd/system/pi-network-inspector.service /etc/systemd/system/pni-capture.service /etc/pi-network-inspector.env /etc/pi-network-inspector-capture.env
systemctl daemon-reload
rm -rf /opt/pi-network-inspector
if ((PURGE_DATA)); then
  rm -rf /var/lib/pi-network-inspector
  echo 'Application and stored records removed.'
else
  echo 'Link Inspector removed; /var/lib/pi-network-inspector and saved records were preserved.'
  echo 'To erase them later, rerun with --purge-data.'
fi
