Link Inspector implementation specification \| Version 1.0 \| 17 December 2026

# 01 Mission and scope

Build a headless, portable Raspberry Pi 4 appliance that is temporarily inserted between a network switch and a passive patch panel. It forwards ordinary Ethernet traffic while identifying the switch-facing connection and endpoint-facing devices. A laptop connected to the built-in RJ45 port displays live results and saves network documentation through an offline web application.

## Instructions to the implementing AI agent

- Implement a working repository, not just a design or mock-up. Use the fixed hardware topology in this document. Do not silently substitute Wi-Fi or USB gadget mode.

- Inspect the actual OS, network manager, interfaces and adapter MAC addresses before applying configuration. If hardware is unavailable, create the software, fixtures and installer; mark hardware-dependent validation pending.

- Prefer simple, maintainable components and passive metadata collection. Never invent discovery values or report unexecuted tests as passed.

- Apply network changes only with operator approval, a rollback path and local recovery access. Start in an authorized lab network; do not deploy to production automatically.

## Scope and priorities

P0: persistent bridge, isolated management, link status, LLDP/CDP, passive MAC/IP discovery, live dashboard, connection records, CSV/JSON exports, startup and recovery. P1: hostname, offline vendor lookup, device-type hints, VLAN observations, rates, diagnostics. Defer active scans, SNMP/API integrations, PoE and hardware bypass to future versions.

## Deliverables

Source code, dependency manifest, installation and uninstall/rollback scripts, example configuration, systemd units, offline UI assets, fixture-based tests, README, hardware test checklist and final implementation report. Include known limitations and reproducible setup commands.

# 02 Hardware and topology

Switch RJ45 ── USB NIC A (switch0) ┐  
├── br0 (Layer 2 only)  
Patch panel ── USB NIC B (edge0) ──┘  
│ Raspberry Pi 4  
└── Endpoint │ built-in RJ45 (mgmt0)  
└── Laptop (direct Ethernet)  
USB-C power supply ──────── Pi power input

| Component       | Requirement                                                                                                                                  |
|-----------------|----------------------------------------------------------------------------------------------------------------------------------------------|
| Raspberry Pi 4  | Existing board; Raspberry Pi OS Lite 64-bit; microSD card.                                                                                   |
| USB NIC A and B | Two USB 3.0 Gigabit Ethernet adapters, preferably Linux-supported chipsets (e.g. RTL8153). Connect to blue USB ports. Label each physically. |
| Built-in RJ45   | Dedicated laptop management; never a bridge member.                                                                                          |
| Power           | Suitable 5 V / 3 A USB-C Pi supply; check undervoltage and USB adapter stability.                                                            |
| Cabling         | Direct laptop Ethernet cable plus short patch cable; laptop USB Ethernet adapter if required.                                                |

## Interface contract

| Logical role     | Address / behavior                                 |
|------------------|----------------------------------------------------|
| mgmt0 (built-in) | 192.168.77.1/24; dashboard TCP 8080; SSH optional. |
| switch0 (USB A)  | No IPv4/IPv6 address; ingress switch discovery.    |
| edge0 (USB B)    | No IPv4/IPv6 address; ingress endpoint discovery.  |
| br0              | Only switch0 and edge0; no IP address.             |
| Laptop           | 192.168.77.2/24; no gateway or DNS on this link.   |
| wlan0            | Disabled after provisioning.                       |

Names above are logical, not guaranteed kernel names. Bind roles to verified permanent adapter MACs and physical port labels; reject duplicate/unknown mappings. Provide a configuration override if the management subnet conflicts with laptop routes.

# 03 Network provisioning and isolation

## Provisioning sequence

- Use Raspberry Pi Imager to install Raspberry Pi OS Lite (64-bit), hostname pi-inspector, user inspector, unique password or SSH key, timezone Europe/Berlin. Enable SSH for setup if needed. Temporary Wi-Fi/internet may be used for package installation only.

- Inventory with ip -br link, ip -br addr, nmcli device status, ethtool -i \<iface\>, ethtool -P \<iface\>. Record roles in configuration; confirm by unplugging each USB NIC in turn.

- Use one persistent network configuration owner (prefer NetworkManager on supported Raspberry Pi OS). Create a manual management profile and an unnumbered bridge profile with two explicit port profiles. Disable IPv4/IPv6 on bridge and ports, including link-local addressing; verify no DHCP/autoconnect profiles compete.

- Disable routing (IPv4 and IPv6 forwarding), NAT, proxy ARP, Wi-Fi and unnecessary discovery services. Restrict local services/firewall to management interface and subnet. Do not use shared connection mode.

- Configure bridge for a single point-to-point inline path; disable STP for this controlled topology only, do not enable VLAN filtering by default, and test transparent tagged traffic. Never attach both ends to the same switch as a loop.

## Suggested package baseline

sudo apt update  
sudo apt install -y iproute2 ethtool tcpdump lldpd \\  
python3 python3-venv python3-scapy python3-flask

Use a production WSGI server (e.g. Gunicorn), SQLite and optional offline IEEE OUI data. Verify package availability on installed OS. Pin application dependencies and bundle static assets locally; no CDN.

## Verification and recovery

ip -br addr  
bridge link  
bridge vlan show  
ip route  
ss -lntup

Installer must back up existing profiles and settings, support dry-run, validate management reachability, and provide rollback/uninstall. Keep a local recovery method before changes. Do not blindly enslave eth0. Refuse bridge startup if role mapping is incomplete.

# 04 Passive discovery engine

| Field                                                                 | Evidence / rules                                                                                                                                                     |
|-----------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Switch name, chassis, port ID, port description, model, management IP | Parse LLDP TLVs and CDP advertisements on switch-side ingress. Retain raw port identifier and distinguish description. Missing advertisement = unknown.              |
| VLAN                                                                  | Record advertised PVID/native VLAN separately from observed 802.1Q tags. Untagged traffic does not establish a VLAN ID.                                              |
| Endpoint MAC, IPv4/IPv6                                               | Learn from edge-side ingress source MAC and ARP, DHCP, IPv4/IPv6 source addresses or NDP. Ignore multicast/invalid sources; handle multiple MACs/IPs.                |
| Hostname                                                              | Correlate DHCP hostname/FQDN, mDNS or NetBIOS announcements with source identity; allow multiple names.                                                              |
| Vendor / type / OS                                                    | Offline OUI lookup identifies MAC allocation holder, not necessarily device maker. Mark randomized MAC and type/OS inference as estimates; unknown when unsupported. |
| Link and traffic                                                      | Read carrier, speed, duplex and errors via ethtool/sysfs; derive rates from counter deltas using monotonic time.                                                     |

## Implementation rules

- Use ingress-only packet capture per physical USB NIC (e.g. AF_PACKET with PACKET_OUTGOING excluded); verify direction with fixtures and real traffic. Do not infer endpoint identity from forwarded egress or bridge-wide captures.

- Parse discovery advertisements directly or use lldpd in verified receive-only mode restricted to intended interfaces. Do not emit LLDP/CDP or other probes by default. LLDP/EAPOL and other reserved link-local frames may not traverse a normal Linux bridge.

- Store only selected metadata, timestamps, provenance and confidence; no full packets, payload dumps or credentials. Handle malformed packets and bound CPU, memory, capture queues and per-session device count.

- Maintain session ID, first/last seen, link state and per-field evidence. Invalidate live results on either link loss or adapter replacement; reset counters on reconnect. Provide manual new-session control. Historical saved records remain unchanged.

# 05 Application and API

## Suggested implementation structure

pni/  
discovery/ \# protocol parsing and correlation  
interfaces/ \# role mapping, carrier and counters  
web/ \# Flask routes, templates, local CSS/JS  
storage/ \# SQLite schema and exports  
tests/ \# synthetic frames and API tests  
deploy/ \# systemd, installer, rollback  
config.example.toml  
README.md

Separate privileged capture from the unprivileged web service. Grant only necessary capture capabilities (e.g. CAP_NET_RAW); network provisioning is a separate administrative action. Expose sanitized state over a restricted Unix socket or local database; do not expose shell execution via HTTP.

| Endpoint                | Contract                                                            |
|-------------------------|---------------------------------------------------------------------|
| GET /                   | Dashboard, responsive desktop layout.                               |
| GET /api/status         | Bridge, links, counters, temperature, uptime, errors.               |
| GET /api/discovery      | Session ID, switch fields, endpoint array, timestamps and evidence. |
| POST /api/session/reset | Clear live state; confirm action. No network scans.                 |
| GET /api/records        | List saved connection records.                                      |
| POST /api/records       | Save current snapshot and manual location fields.                   |
| PATCH /api/records/{id} | Edit documentation fields, preserve discovery provenance.           |
| GET /api/export.csv     | Export saved records as UTF-8 CSV.                                  |
| GET /api/export.json    | Export versioned JSON with complete evidence.                       |

API routes are proposed defaults. Validate inputs, limit lengths and request size, use parameterized SQL, escape HTML, disable debug mode and protect write actions with CSRF and a local authenticated session or equivalent access control. Bind HTTP only to 192.168.77.1; do not listen on all interfaces. Store secrets outside source control.

## Data model

Record ID, schema version, session ID, saved timestamp (UTC), rack, panel, patch port, room/socket, notes, switch observation, endpoint observations, VLAN evidence, link metrics and field-level provenance. Use transactions, schema migrations and restrictive file permissions. Neutralize spreadsheet formula injection in CSV text fields. Support multiple endpoints without losing their association with the same connection.

# 06 Dashboard and operator workflow

## Dashboard layout

| Switch side                                   | Endpoint side                       |
|-----------------------------------------------|-------------------------------------|
| Carrier, speed, duplex                        | Carrier, speed, duplex              |
| Switch name, vendor, model                    | Hostname(s), vendor hint            |
| Chassis ID, physical port ID/description      | MAC, IP addresses, device/OS hint   |
| Management IP, advertised VLAN, observed tags | Discovery evidence and last seen    |
| LLDP/CDP age and confidence                   | Multiple endpoints shown separately |

Above the panels: bridge state, session ID and warnings. Below: per-direction traffic rates, errors, Pi temperature and uptime; rack/panel/port, room/socket and notes fields; Save record, New session, Refresh and export controls. Include saved-record search and edit. Update live state every 2–5 seconds (proposed default). Clearly show unknown, estimated, stale and disconnected states; never use simulated data in production UI.

## Operator workflow

1.  Power the Pi; connect laptop to integrated RJ45. Set laptop Ethernet to 192.168.77.2/24 without gateway. Open http://192.168.77.1:8080.

2.  Confirm roles and bridge readiness. Verify the endpoint is non-PoE and approved for a brief outage.

3.  Unplug the switch patch cable from the selected patch panel port and insert it into USB NIC A (switch0). Connect USB NIC B (edge0) to the now-empty patch panel port.

4.  Wait for links and discovery; review both sides. If the endpoint is silent or LLDP/CDP is disabled, leave missing values unknown.

5.  Enter physical rack, patch panel and port label manually. Save the snapshot. Export records as needed.

6.  Restore the original patch cable, confirm endpoint service is restored, and move to the next port. Start a new session if necessary.

## Operational safeguards

Insertion/removal breaks the physical link briefly. A powered-down Pi interrupts traffic; no hardware bypass exists. Standard USB Ethernet adapters do not pass PoE. Do not use on critical links, PoE-dependent equipment or authentication-sensitive networks until separately validated. A passive patch panel does not expose its port label electronically.

# 07 Acceptance tests and delivery

| Test                 | Pass criterion                                                                                                                                                    |
|----------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Role persistence     | Correct physical NIC roles after reboot and USB replug; unknown adapters fail safely.                                                                             |
| Isolation            | Only management NIC has an IP; laptop reaches UI; inspected side cannot access management, route or DHCP services.                                                |
| Forwarding           | Bidirectional ARP, DHCP and normal IP traffic pass through in lab. Verify tagged VLAN frames and record any protocol exceptions.                                  |
| Discovery            | Known LLDP/CDP frames yield correct switch/port; endpoint ingress yields correct MAC/IP; missing evidence remains unknown.                                        |
| Direction / sessions | No switch-side forwarded traffic misidentified as endpoint; link loss clears live state; saved snapshots remain intact.                                           |
| Multiple devices     | Several edge MACs/IPs represented independently. Malformed frames do not crash capture.                                                                           |
| Offline / restart    | UI works with internet and Wi-Fi off; reboot restores services and records; no external asset requests.                                                           |
| Exports / access     | CSV and JSON match saved records; formula injection and input validation tested; unauthorized writes rejected.                                                    |
| Performance          | Measure direct vs inline throughput, latency, packet loss, CPU, temperature and errors in both directions. Report actual results; no assumed line-rate guarantee. |
| Recovery             | Stop/restart services, remove adapters, power cycle in lab; rollback restores original profiles.                                                                  |

## Definition of done

Provide reproducible installation instructions and automated test output. Record OS version, adapter chipsets, role mappings, actual measurements and any deviations. Mark hardware tests pending if no physical Pi is available. Do not claim production readiness until lab and site-specific testing pass.

## Open decisions and future work

User has not specified OS already installed, adapter models, laptop OS, target switch vendor, or authentication policy. Defaults in this document are proposals, not verified hardware settings. Future work: optional authorized SNMP/API enrichment, 802.1X/control-frame compatibility, PoE-capable hardware and fail-open bypass. Verify exact OS/package behavior against official documentation before implementation.
