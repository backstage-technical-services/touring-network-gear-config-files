#!/usr/bin/env python3
"""Dependency-free structural and FW26 event checks for network configs."""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable


VLAN_MIN = 1
VLAN_MAX = 4094
IOS_ROOTS = (
    "bts_touring_rack_switches_tidy_configs_2024",
    "bts_cisco_3702_ap",
)
HP_PREFIXES = ("bts_hp_", "bts_bucs_")


@dataclass(frozen=True)
class Diagnostic:
    severity: str
    code: str
    path: str
    line: int
    message: str


@dataclass
class Interface:
    name: str
    line: int
    access_vlan: int | None = None
    mode: str | None = None
    allowed_vlans: set[int] | None = None
    shutdown: bool = False
    management_ip: str | None = None


@dataclass
class CiscoConfig:
    hostname: str | None = None
    hostnames: list[tuple[int, str]] = field(default_factory=list)
    vlans: dict[int, int] = field(default_factory=dict)
    interfaces: dict[str, Interface] = field(default_factory=dict)
    access_references: list[tuple[int, int]] = field(default_factory=list)
    trunk_references: list[tuple[int, int]] = field(default_factory=list)
    diagnostics: list[Diagnostic] = field(default_factory=list)


def parse_vlan_list(value: str, defined_vlans: set[int]) -> set[int]:
    """Parse a Cisco VLAN list including comma-separated inclusive ranges."""
    value = value.strip()
    if value == "all":
        return set(defined_vlans)
    if value == "none":
        return set()

    result: set[int] = set()
    for token in re.split(r"\s*,\s*", value):
        if not token:
            raise ValueError("empty VLAN-list item")
        match = re.fullmatch(r"(\d+)(?:-(\d+))?", token)
        if not match:
            raise ValueError(f"invalid VLAN-list item {token!r}")
        start = int(match.group(1))
        end = int(match.group(2) or start)
        if start > end:
            raise ValueError(f"descending VLAN range {token!r}")
        if start < VLAN_MIN or end > VLAN_MAX:
            raise ValueError(f"VLAN range {token!r} is outside 1-4094")
        result.update(range(start, end + 1))
    return result


def _diagnostic(
    severity: str, code: str, path: str, line: int, message: str
) -> Diagnostic:
    return Diagnostic(severity, code, path, line, message)


def parse_cisco(text: str, path: str) -> CiscoConfig:
    parsed = CiscoConfig()
    current: Interface | None = None
    current_ssid: str | None = None
    seen_ssids: set[str] = set()

    def finish_interface() -> None:
        nonlocal current
        if current is None:
            return
        if current.name in parsed.interfaces:
            parsed.diagnostics.append(
                _diagnostic(
                    "error",
                    "IOS004",
                    path,
                    current.line,
                    f"duplicate interface stanza {current.name}",
                )
            )
        else:
            parsed.interfaces[current.name] = current
        current = None

    for line_number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("!"):
            finish_interface()
            current_ssid = None
            continue

        at_global_level = not raw[:1].isspace()
        hostname_match = (
            re.fullmatch(r'hostname\s+("[^"]+"|\S+)', line) if at_global_level else None
        )
        if hostname_match:
            hostname = hostname_match.group(1).strip('"')
            parsed.hostnames.append((line_number, hostname))
            parsed.hostname = hostname
            continue

        vlan_match = re.fullmatch(r"vlan\s+(\d+)", line) if at_global_level else None
        if vlan_match:
            vlan_id = int(vlan_match.group(1))
            if not VLAN_MIN <= vlan_id <= VLAN_MAX:
                parsed.diagnostics.append(
                    _diagnostic("error", "IOS002", path, line_number, "VLAN ID is outside 1-4094")
                )
            elif vlan_id in parsed.vlans:
                parsed.diagnostics.append(
                    _diagnostic("error", "IOS003", path, line_number, f"duplicate VLAN {vlan_id}")
                )
            else:
                parsed.vlans[vlan_id] = line_number
            current_ssid = None
            continue

        interface_match = re.fullmatch(r"interface\s+(.+)", line) if at_global_level else None
        if interface_match:
            finish_interface()
            current = Interface(interface_match.group(1), line_number)
            current_ssid = None
            continue

        ssid_match = re.fullmatch(r"dot11\s+ssid\s+(\S+)", line) if at_global_level else None
        if ssid_match:
            current_ssid = ssid_match.group(1)
            if current_ssid in seen_ssids:
                parsed.diagnostics.append(
                    _diagnostic(
                        "error",
                        "IOS006",
                        path,
                        line_number,
                        f"duplicate wireless SSID stanza {current_ssid}",
                    )
                )
            seen_ssids.add(current_ssid)
            current = None
            continue

        if current is not None:
            access_match = re.fullmatch(r"switchport access vlan\s+(\d+)", line)
            if access_match:
                current.access_vlan = int(access_match.group(1))
                parsed.access_references.append((line_number, current.access_vlan))
                continue

            mode_match = re.fullmatch(r"switchport mode\s+(access|trunk)", line)
            if mode_match:
                current.mode = mode_match.group(1)
                continue

            allowed_match = re.fullmatch(r"switchport trunk allowed vlan\s+(.+)", line)
            if allowed_match:
                expression = allowed_match.group(1).strip()
                operation = "replace"
                for prefix in ("add ", "remove ", "except "):
                    if expression.startswith(prefix):
                        operation = prefix.strip()
                        expression = expression[len(prefix) :].strip()
                        break
                try:
                    vlan_set = parse_vlan_list(expression, set(parsed.vlans))
                except ValueError as exc:
                    parsed.diagnostics.append(
                        _diagnostic("error", "IOS007", path, line_number, f"invalid trunk VLAN list: {exc}")
                    )
                    continue
                if operation == "replace":
                    current.allowed_vlans = vlan_set
                elif current.allowed_vlans is None:
                    current.allowed_vlans = set(parsed.vlans)
                if operation == "add":
                    current.allowed_vlans.update(vlan_set)
                elif operation == "remove":
                    current.allowed_vlans.difference_update(vlan_set)
                elif operation == "except":
                    current.allowed_vlans = set(parsed.vlans).difference(vlan_set)
                if operation in ("replace", "add"):
                    parsed.trunk_references.extend((line_number, vlan) for vlan in vlan_set)
                continue

            if line == "shutdown":
                current.shutdown = True
            elif line == "no shutdown":
                current.shutdown = False
            elif current.name.lower() == "vlan2":
                address_match = re.fullmatch(r"ip address\s+(\d{1,3}(?:\.\d{1,3}){3})\s+\S+", line)
                if address_match:
                    current.management_ip = address_match.group(1)
            continue

        if current_ssid is not None:
            ssid_vlan = re.fullmatch(r"vlan\s+(\d+)", line)
            if ssid_vlan and not VLAN_MIN <= int(ssid_vlan.group(1)) <= VLAN_MAX:
                parsed.diagnostics.append(
                    _diagnostic("error", "IOS008", path, line_number, "SSID VLAN ID is outside 1-4094")
                )

    finish_interface()

    if len(parsed.hostnames) != 1:
        parsed.diagnostics.append(
            _diagnostic(
                "error",
                "IOS001",
                path,
                parsed.hostnames[1][0] if len(parsed.hostnames) > 1 else 1,
                "expected exactly one hostname command",
            )
        )
    if not parsed.interfaces:
        parsed.diagnostics.append(
            _diagnostic("error", "IOS005", path, 1, "no interface stanzas found")
        )

    defined = set(parsed.vlans)
    for line_number, vlan_id in parsed.access_references:
        if vlan_id not in defined:
            parsed.diagnostics.append(
                _diagnostic("error", "IOS009", path, line_number, f"access port references undefined VLAN {vlan_id}")
            )
    for line_number, vlan_id in parsed.trunk_references:
        if vlan_id not in defined:
            parsed.diagnostics.append(
                _diagnostic("error", "IOS010", path, line_number, f"trunk references undefined VLAN {vlan_id}")
            )
    return parsed


def parse_hp_port_list(value: str) -> set[int]:
    ports: set[int] = set()
    for token in re.split(r"\s*,\s*", value.strip()):
        match = re.fullmatch(r"(\d+)(?:-(\d+))?", token)
        if not match:
            raise ValueError(f"invalid port-list item {token!r}")
        start = int(match.group(1))
        end = int(match.group(2) or start)
        if start < 1 or end < start:
            raise ValueError(f"invalid port range {token!r}")
        ports.update(range(start, end + 1))
    return ports


def lint_hp(text: str, path: str) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    hostnames = [
        (number, match.group(1).strip('"'))
        for number, line in enumerate(text.splitlines(), start=1)
        if (match := re.fullmatch(r'\s*hostname\s+("[^"]+"|\S+)\s*', line))
    ]
    if len(hostnames) != 1:
        diagnostics.append(
            _diagnostic(
                "error",
                "HP001",
                path,
                hostnames[1][0] if len(hostnames) > 1 else 1,
                "expected exactly one hostname command",
            )
        )

    vlans: dict[int, int] = {}
    untagged: dict[int, tuple[int, int]] = {}
    active_vlan: int | None = None
    active_vlan_line = 0
    exited = True

    for line_number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        vlan_match = re.fullmatch(r"vlan\s+(\d+)", line)
        if vlan_match:
            if active_vlan is not None and not exited:
                diagnostics.append(
                    _diagnostic("error", "HP003", path, active_vlan_line, "VLAN section is missing exit")
                )
            active_vlan = int(vlan_match.group(1))
            active_vlan_line = line_number
            exited = False
            if not VLAN_MIN <= active_vlan <= VLAN_MAX:
                diagnostics.append(
                    _diagnostic("error", "HP002", path, line_number, "VLAN ID is outside 1-4094")
                )
            elif active_vlan in vlans:
                diagnostics.append(
                    _diagnostic("error", "HP004", path, line_number, f"duplicate VLAN {active_vlan}")
                )
            else:
                vlans[active_vlan] = line_number
            continue
        if active_vlan is None:
            continue
        if line == "exit":
            active_vlan = None
            exited = True
            continue
        membership = re.fullmatch(r"(tagged|untagged)\s+(.+)", line)
        if not membership:
            continue
        try:
            ports = parse_hp_port_list(membership.group(2))
        except ValueError as exc:
            diagnostics.append(
                _diagnostic("error", "HP005", path, line_number, f"invalid port membership: {exc}")
            )
            continue
        if membership.group(1) == "untagged":
            for port in ports:
                previous = untagged.get(port)
                if previous is not None and previous[0] != active_vlan:
                    diagnostics.append(
                        _diagnostic(
                            "error",
                            "HP006",
                            path,
                            line_number,
                            f"port {port} is untagged in VLANs {previous[0]} and {active_vlan}",
                        )
                    )
                else:
                    untagged[port] = (active_vlan, line_number)

    if active_vlan is not None and not exited:
        diagnostics.append(
            _diagnostic("error", "HP003", path, active_vlan_line, "VLAN section is missing exit")
        )
    if not vlans:
        diagnostics.append(_diagnostic("error", "HP007", path, 1, "no VLAN sections found"))
    return diagnostics


def classify_config(path: Path, root: Path) -> str | None:
    relative = path.relative_to(root).as_posix()
    if relative.startswith(IOS_ROOTS[0] + "/") or path.name.startswith(IOS_ROOTS[1]):
        return "cisco"
    if path.name.startswith(HP_PREFIXES):
        return "hp"
    return None


def is_config_candidate(path: Path, root: Path) -> bool:
    relative = path.relative_to(root).as_posix()
    return (
        relative.startswith(IOS_ROOTS[0] + "/")
        or path.name.startswith(IOS_ROOTS[1])
        or path.name.startswith(HP_PREFIXES)
    )


def _parse_event_config(root: Path, switch: dict) -> tuple[CiscoConfig | None, list[Diagnostic]]:
    relative = switch["config"]
    path = root / Path(relative)
    display_path = Path(relative).as_posix()
    if not path.is_file():
        return None, [
            _diagnostic("error", "EVT001", display_path, 1, f"missing config for event switch {switch['name']}")
        ]
    text = path.read_text(encoding="utf-8", errors="replace")
    parsed = parse_cisco(text, display_path)
    diagnostics: list[Diagnostic] = []
    if parsed.hostname != switch["hostname"]:
        diagnostics.append(
            _diagnostic(
                "error",
                "EVT002",
                display_path,
                1,
                f"expected hostname {switch['hostname']} for event switch {switch['name']}",
            )
        )

    management_interfaces = [
        interface
        for name, interface in parsed.interfaces.items()
        if name.lower() == "vlan2" and interface.management_ip is not None
    ]
    actual_management_ips = {interface.management_ip for interface in management_interfaces}
    if switch["management_ip"] not in actual_management_ips:
        diagnostics.append(
            _diagnostic(
                "error",
                "EVT003",
                display_path,
                management_interfaces[0].line if management_interfaces else 1,
                f"management SVI does not use expected address for {switch['name']}",
            )
        )

    required_vlans = set(switch.get("required_vlans", []))
    defined = set(parsed.vlans)
    for vlan_id in sorted(required_vlans.difference(defined)):
        diagnostics.append(
            _diagnostic(
                "error",
                "EVT004",
                display_path,
                1,
                f"event VLAN {vlan_id} is not defined on {switch['name']}",
            )
        )

    minimum_access = int(switch.get("minimum_access_ports_per_vlan", 1))
    access_counts: dict[int, int] = {}
    for interface in parsed.interfaces.values():
        if (
            interface.access_vlan is not None
            and interface.mode == "access"
            and not interface.name.lower().startswith("vlan")
            and not interface.shutdown
        ):
            access_counts[interface.access_vlan] = access_counts.get(interface.access_vlan, 0) + 1
    for vlan_id in sorted(required_vlans):
        if access_counts.get(vlan_id, 0) < minimum_access:
            diagnostics.append(
                _diagnostic(
                    "error",
                    "EVT005",
                    display_path,
                    1,
                    f"event VLAN {vlan_id} has fewer than {minimum_access} eligible access ports on {switch['name']}",
                )
            )

    trunk_vlans: set[int] = set()
    for interface in parsed.interfaces.values():
        if interface.mode == "trunk" and not interface.shutdown:
            trunk_vlans.update(
                defined if interface.allowed_vlans is None else interface.allowed_vlans
            )
    for vlan_id in sorted(required_vlans.difference(trunk_vlans)):
        diagnostics.append(
            _diagnostic(
                "error",
                "EVT006",
                display_path,
                1,
                f"no enabled trunk carries event VLAN {vlan_id} on {switch['name']}",
            )
        )
    return parsed, diagnostics


def run(root: Path, policy_path: Path) -> tuple[list[Diagnostic], int]:
    diagnostics: list[Diagnostic] = []
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    policy_switches = policy.get("switches", [])
    for switch in policy_switches:
        switch["required_vlans"] = policy["required_vlans"]
        switch["minimum_access_ports_per_vlan"] = policy["minimum_access_ports_per_vlan"]

    config_files = sorted(path for path in root.rglob("*.txt") if is_config_candidate(path, root))
    recognized = 0
    for path in config_files:
        family = classify_config(path, root)
        relative = path.relative_to(root).as_posix()
        if family is None:
            diagnostics.append(
                _diagnostic("error", "CFG001", relative, 1, "configuration file is not classified")
            )
            continue
        recognized += 1
        text = path.read_text(encoding="utf-8", errors="replace")
        if family == "cisco":
            diagnostics.extend(parse_cisco(text, relative).diagnostics)
        else:
            diagnostics.extend(lint_hp(text, relative))

    for switch in policy_switches:
        _, event_diagnostics = _parse_event_config(root, switch)
        diagnostics.extend(event_diagnostics)

    if recognized == 0:
        diagnostics.append(
            _diagnostic("error", "CFG002", ".", 1, "no recognized config files found")
        )
    return diagnostics, recognized


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument(
        "--policy",
        type=Path,
        default=None,
        help="event assertion JSON (defaults to validation/event_assertions.json)",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    policy_path = (args.policy or root / "validation" / "event_assertions.json").resolve()
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    print(f"Event scope: {policy['scope']}")
    for note in policy.get("coverage_notes", []):
        print(f"Coverage note: {note}")
    diagnostics, recognized = run(root, policy_path)
    for diagnostic in diagnostics:
        print(
            f"{diagnostic.severity.upper()} {diagnostic.code} "
            f"{diagnostic.path}:{diagnostic.line}: {diagnostic.message}"
        )
    errors = sum(item.severity == "error" for item in diagnostics)
    print(
        f"Checked {recognized} recognized config files; "
        f"{len(diagnostics)} diagnostics ({errors} errors)."
    )
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
