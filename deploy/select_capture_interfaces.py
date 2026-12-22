#!/usr/bin/env python3
"""Select capture interfaces, then persist their permanent MAC role mapping."""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

SYS_CLASS_NET = Path("/sys/class/net")
INTERFACE_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,15}")
PERMANENT_ADDRESS_RE = re.compile(
    r"^\s*Permanent address:\s*((?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})\s*$", re.MULTILINE
)


class SelectionError(ValueError):
    """The selected capture interfaces are invalid or unsafe."""


@dataclass(frozen=True)
class InterfaceInfo:
    name: str
    driver: str
    carrier: str
    has_global_address: bool
    default_route: bool

    @property
    def selectable(self) -> bool:
        return not self.has_global_address and not self.default_route


def _run_ip(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, check=False, timeout=5)


def _output(runner: Callable[[list[str]], subprocess.CompletedProcess[str]], args: list[str]) -> str:
    try:
        result = runner(args)
    except (OSError, subprocess.SubprocessError) as exc:
        raise SelectionError(f"Could not inspect network interfaces with {' '.join(args)}: {exc}") from exc
    if result.returncode != 0:
        detail = result.stderr.strip() or f"exit status {result.returncode}"
        raise SelectionError(f"Could not inspect network interfaces with {' '.join(args)}: {detail}")
    return result.stdout


def read_permanent_mac(
    interface: str,
    *,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] = _run_ip,
) -> str:
    """Read and validate the NIC's permanent hardware address with ethtool."""
    if not INTERFACE_NAME_RE.fullmatch(interface):
        raise SelectionError(f"Invalid Linux interface name: {interface!r}")
    output = _output(runner, ["ethtool", "-P", interface])
    match = PERMANENT_ADDRESS_RE.search(output)
    if not match:
        raise SelectionError(f"ethtool did not report a permanent MAC address for {interface}")
    address = match.group(1).lower()
    octets = address.split(":")
    if len(octets) != 6 or any(len(octet) != 2 for octet in octets) or address == "00:00:00:00:00:00" or int(octets[0], 16) & 1:
        raise SelectionError(f"{interface} does not report a usable unicast permanent MAC address")
    return address


def read_permanent_macs(
    switch_interface: str,
    edge_interface: str,
    *,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] = _run_ip,
) -> dict[str, str]:
    """Return the selected interfaces' distinct permanent addresses by role."""
    mapping = {
        "switch0": read_permanent_mac(switch_interface, runner=runner),
        "edge0": read_permanent_mac(edge_interface, runner=runner),
    }
    if len(set(mapping.values())) != 2:
        raise SelectionError("The selected interfaces report the same permanent MAC address")
    return mapping


def render_capture_environment(
    existing: str,
    switch_mac: str,
    edge_mac: str,
    state_path: str,
    reset_path: str,
) -> str:
    """Replace capture role/path settings while preserving unrelated env lines."""
    managed = {
        "PNI_SWITCH_MAC", "PNI_EDGE_MAC", "PNI_SWITCH_INTERFACE", "PNI_EDGE_INTERFACE",
        "PNI_LIVE_STATE_PATH", "PNI_RESET_PATH",
    }
    lines = []
    for line in existing.splitlines():
        key, separator, _value = line.partition("=")
        if not (separator and key in managed):
            lines.append(line)
    lines.extend([
        f"PNI_SWITCH_MAC={switch_mac}",
        f"PNI_EDGE_MAC={edge_mac}",
        f"PNI_LIVE_STATE_PATH={state_path}",
        f"PNI_RESET_PATH={reset_path}",
    ])
    return "\n".join(lines) + "\n"


def write_capture_environment(
    target: str | Path,
    source: str | Path | None,
    switch_interface: str,
    edge_interface: str,
    state_path: str,
    reset_path: str,
    *,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] = _run_ip,
) -> dict[str, str]:
    """Save the selected interfaces' MACs while preserving unrelated settings."""
    mapping = read_permanent_macs(switch_interface, edge_interface, runner=runner)
    existing = ""
    if source is not None:
        try:
            existing = Path(source).read_text(encoding="utf-8")
        except FileNotFoundError:
            pass
    content = render_capture_environment(
        existing, mapping["switch0"], mapping["edge0"], state_path, reset_path
    )
    Path(target).write_text(content, encoding="utf-8")
    return mapping


def inventory_interfaces(
    *,
    sys_class_net: Path = SYS_CLASS_NET,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] = _run_ip,
) -> list[InterfaceInfo]:
    """List physical interfaces and mark the active management path ineligible."""
    try:
        paths = sorted(sys_class_net.iterdir(), key=lambda path: path.name)
    except OSError as exc:
        raise SelectionError(f"Cannot read Linux interface inventory: {exc}") from exc

    globally_addressed: set[str] = set()
    for line in _output(runner, ["ip", "-o", "address", "show"]).splitlines():
        fields = line.split()
        if len(fields) >= 4 and re.search(r"\bscope\s+global\b", line):
            globally_addressed.add(fields[1].split("@", 1)[0])

    default_routes: set[str] = set()
    for args in (
        ["ip", "-o", "route", "show", "default"],
        ["ip", "-6", "-o", "route", "show", "default"],
    ):
        for line in _output(runner, args).splitlines():
            match = re.search(r"\bdev\s+(\S+)", line)
            if match:
                default_routes.add(match.group(1))

    inventory: list[InterfaceInfo] = []
    for path in paths:
        if not (path / "device").exists():
            continue
        try:
            carrier_value = (path / "carrier").read_text(encoding="ascii").strip()
        except OSError:
            carrier_value = ""
        carrier = "up" if carrier_value == "1" else "down" if carrier_value == "0" else "unknown"
        driver_path = path / "device" / "driver"
        driver = driver_path.resolve().name if driver_path.is_symlink() else "unknown"
        inventory.append(InterfaceInfo(
            name=path.name,
            driver=driver,
            carrier=carrier,
            has_global_address=path.name in globally_addressed,
            default_route=path.name in default_routes,
        ))
    return inventory


def validate_selection(
    switch_interface: str,
    edge_interface: str,
    inventory: list[InterfaceInfo],
) -> dict[str, str]:
    """Validate two distinct, present physical interfaces outside management."""
    mapping = {"switch0": switch_interface.strip(), "edge0": edge_interface.strip()}
    for role, name in mapping.items():
        if not INTERFACE_NAME_RE.fullmatch(name):
            raise SelectionError(f"Invalid Linux interface name for {role}: {name!r}")
    if mapping["switch0"] == mapping["edge0"]:
        raise SelectionError("Switch-facing and device-side interfaces must be different")

    by_name = {item.name: item for item in inventory}
    for role, name in mapping.items():
        item = by_name.get(name)
        if item is None:
            raise SelectionError(f"{name} is not a detected physical Ethernet interface")
        if not item.selectable:
            reasons = []
            if item.has_global_address:
                reasons.append("has a global IP address")
            if item.default_route:
                reasons.append("carries a default route")
            raise SelectionError(f"Refusing {name} for {role}: it {' and '.join(reasons)}; this may be the management path")
    return mapping


def select_interfaces(
    inventory: list[InterfaceInfo],
    *,
    input_fn: Callable[[str], str],
    output_fn: Callable[[str], None],
) -> dict[str, str]:
    """Prompt for the switch-facing and device-side physical interfaces."""
    choices = [item for item in inventory if item.selectable]
    if len(choices) < 2:
        raise SelectionError("At least two unnumbered physical Ethernet interfaces are required; the management path is excluded")

    def choose(role: str, available: list[InterfaceInfo]) -> InterfaceInfo:
        output_fn(f"Available interfaces for the {role} link:")
        for index, item in enumerate(available, 1):
            output_fn(f"  {index}. {item.name} — carrier {item.carrier}, driver {item.driver}")
        while True:
            answer = input_fn(f"Select {role} interface by number (q cancels): ").strip()
            if answer.casefold() in {"q", "quit", "cancel"}:
                raise SelectionError("Interface selection cancelled")
            if answer.isdigit() and 1 <= int(answer) <= len(available):
                return available[int(answer) - 1]
            output_fn("Enter one of the listed numbers, or q to cancel.")

    switch = choose("switch-facing", choices)
    edge = choose("device-side", [item for item in choices if item.name != switch.name])
    mapping = validate_selection(switch.name, edge.name, inventory)
    output_fn(f"Selected switch-facing: {switch.name}; device-side: {edge.name}.")
    return mapping


def _stderr_input(prompt: str) -> str:
    print(prompt, end="", file=sys.stderr, flush=True)
    return input()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--validate", action="store_true", help="validate explicit interface names")
    parser.add_argument("--read-permanent-macs", action="store_true", help="read permanent MACs for explicit interface names")
    parser.add_argument("--write-environment", help="write a capture environment file using selected permanent MACs")
    parser.add_argument("--source-environment", help="preserve unrelated settings from this existing file")
    parser.add_argument("--state-path", default="/var/lib/pi-network-inspector/live/state.json")
    parser.add_argument("--reset-path", default="/var/lib/pi-network-inspector/live/reset.request")
    parser.add_argument("--switch-interface")
    parser.add_argument("--edge-interface")
    args = parser.parse_args(argv)
    try:
        provided = (args.switch_interface is not None, args.edge_interface is not None)
        if provided[0] != provided[1]:
            raise SelectionError("Provide both --switch-interface and --edge-interface, or neither")
        inventory = inventory_interfaces()
        if args.validate or args.read_permanent_macs or args.write_environment or provided[0]:
            if not provided[0]:
                raise SelectionError("This mode requires both interface names")
            interface_mapping = validate_selection(args.switch_interface, args.edge_interface, inventory)
            if args.write_environment:
                mapping = write_capture_environment(
                    args.write_environment,
                    args.source_environment,
                    interface_mapping["switch0"],
                    interface_mapping["edge0"],
                    args.state_path,
                    args.reset_path,
                )
            elif args.read_permanent_macs:
                mapping = read_permanent_macs(
                    interface_mapping["switch0"], interface_mapping["edge0"]
                )
            else:
                mapping = interface_mapping
        else:
            if not sys.stdin.isatty():
                raise SelectionError("Interactive selection needs a terminal; pass both interface-name options")
            mapping = select_interfaces(inventory, input_fn=_stderr_input, output_fn=lambda text: print(text, file=sys.stderr))
    except (EOFError, SelectionError) as exc:
        print(f"capture interface selection: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(mapping))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
