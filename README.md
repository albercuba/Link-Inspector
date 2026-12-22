# Link Inspector

Link Inspector is a local Linux dashboard and passive Ethernet discovery service. It records sanitized LLDP/CDP, ARP, DHCP-hostname, IP, link, and capture-health metadata. It does not save raw packet frames.

The public software name is Link Inspector. Historical `PNI_*` variable names, service names, and `/var/lib/pi-network-inspector` paths remain unchanged for compatibility with existing deployments.

## Supported systems

The installer targets systemd-based Debian-family Linux, including Raspberry Pi OS, Debian, and Ubuntu. Capture requires Linux AF_PACKET support. Other distributions are not supported by the installer yet.

## Install from a GitHub clone

Clone your repository and enter the project directory:

```sh
git clone https://github.com/<your-account>/<your-repository>.git
cd <your-repository>
```

The installer defaults to a loopback-only dashboard and does not change networking. For dashboard-only installation:

```sh
sudo bash deploy/install.sh --dry-run
sudo bash deploy/install.sh
```

For passive capture as well, the installer interactively lists physical Ethernet interfaces with their driver and carrier state. It excludes interfaces with a global IP address or a default route so the active management path is not offered for capture. Choose the interface connected toward the switch, then the one connected toward the device. The installer reads each selected adapter's permanent MAC with `ethtool -P`, displays the role-to-MAC mapping for confirmation, and saves those MACs in the protected capture environment. Capture then resolves those saved permanent MACs to the current Linux interface names at service start, so ordinary interface renaming does not change the roles.

```sh
sudo bash deploy/install.sh --dry-run --capture
sudo bash deploy/install.sh --capture
```

For scripted setup, provide the Linux interface names directly:

```sh
sudo bash deploy/install.sh --dry-run --capture \
  --switch-interface <switch-facing-name> \
  --edge-interface <device-side-name>

sudo bash deploy/install.sh --capture \
  --switch-interface <switch-facing-name> \
  --edge-interface <device-side-name>
```

If you replace a USB network adapter, run this script from the refreshed project clone to select the replacement ports and save their new permanent MACs:

```sh
sudo bash deploy/reconfigure_capture.sh
```

It backs up the old capture environment, updates only the capture role mapping, restarts and verifies the capture service, and does not change network settings. The capture daemon reads the selected interfaces' current MACs only to ignore the Pi's own LLDP advertisements. The separate guarded bridge-profile tool (`deploy/network_setup.py`) also uses permanent MACs for its independent NetworkManager profile binding.

The installer installs missing `python3-venv`, `iproute2`, and `ethtool` OS packages through `apt-get` when needed, creates a restricted `pni` service account and Python virtual environment, installs pinned app dependencies, creates protected configuration/data directories, and enables the dashboard and (when requested) capture services. Internet access is needed for OS and Python package downloads.

The dashboard listens on `127.0.0.1:8080` by default. From another computer, use an SSH tunnel rather than exposing the dashboard on every network interface:

```sh
ssh -L 8080:127.0.0.1:8080 <linux-user>@<device-address>
```

Then open `http://127.0.0.1:8080/` locally. A generated write password is stored in `/etc/pi-network-inspector.env` and is not printed by the installer. Retrieve it on the device only when needed:

```sh
sudo grep '^PNI_PASSWORD=' /etc/pi-network-inspector.env
```

## Network safety boundary

The installer never edits NetworkManager profiles, addresses, routes, firewall rules, forwarding, Wi-Fi, or bridges. It does not activate the inspection bridge. Bridge profile staging, activation, verification, and rollback are separate operations in `deploy/network_setup.py`; activation is guarded and must not be used on a production link. The built-in management interface must remain outside the inspection bridge.

For an existing installation, do not run the fresh installer; it refuses to overwrite an existing deployment. Use the tested updater in `deploy/upgrade_capture.sh` after reviewing its dry-run. Uninstall with `sudo bash deploy/uninstall.sh`; saved records are retained unless `--purge-data` is explicitly supplied.

## Services and data

- `pi-network-inspector.service`: authenticated local dashboard and SQLite records.
- `pni-capture.service`: optional ingress-only packet capture; the service receives only `CAP_NET_RAW` and publishes sanitized metadata.
- Application data and live metadata: `/var/lib/pi-network-inspector/`.
- Root-protected app configuration: `/etc/pi-network-inspector.env`.
- Optional capture role configuration: `/etc/pi-network-inspector-capture.env`.

Useful commands:

```sh
sudo systemctl status pi-network-inspector pni-capture
sudo journalctl -u pi-network-inspector -n 100 --no-pager
sudo journalctl -u pni-capture -n 100 --no-pager
```

## Development and tests

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -v
```

Run the installer dry-run before installation. It must not change files, packages, services, or network settings. Do not enable demo mode on an appliance used for real records. Hardware-specific bridge forwarding and performance acceptance remain separate lab tests.
