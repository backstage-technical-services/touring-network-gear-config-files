#!/usr/bin/env python3
"""Build FW26 Batfish snapshots and check VLAN reachability."""

from __future__ import annotations

import json
import os
import shutil
import socket
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from scripts.config_lint import CiscoConfig, Interface, parse_cisco


def wait_for_service(host: str, port: int = 9997, timeout: int = 180) -> None:
    deadline = time.monotonic() + timeout
    last_error: OSError | None = None
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=2):
                return
        except OSError as exc:
            last_error = exc
            time.sleep(3)
    raise TimeoutError(
        f"Batfish service did not open {host}:{port} within {timeout}s"
    ) from last_error


def _find_port(
    parsed: CiscoConfig,
    port_number: int,
    role_vlans: set[int],
    label: str,
) -> Interface:
    suffix = f"/{port_number}"
    matches = [
        interface
        for name, interface in parsed.interfaces.items()
        if name.endswith(suffix)
    ]
    if len(matches) != 1:
        raise ValueError(
            f"{parsed.hostname}: expected one interface ending in {suffix} for trunk {label}; "
            f"found {len(matches)}"
        )
    interface = matches[0]
    allowed = set(parsed.vlans) if interface.allowed_vlans is None else interface.allowed_vlans
    if (
        interface.mode != "trunk"
        or interface.shutdown
        or allowed != role_vlans
    ):
        raise ValueError(
            f"{parsed.hostname}[{interface.name}] does not match the enabled {label} "
            "trunk VLAN set"
        )
    return interface


def build_core_links(
    topology: dict[str, Any],
    parsed_switches: dict[str, CiscoConfig],
) -> list[dict[str, dict[str, str]]]:
    """Resolve the documented A/B role and peer-order assumptions to interfaces."""
    role_vlans = {
        "A": set(topology["a_vlans"]),
        "B": set(topology["b_vlans"]),
    }
    if role_vlans["A"] & role_vlans["B"]:
        raise ValueError("A and B trunk VLAN sets must be disjoint")
    if set(topology["peer_order"]) != set(parsed_switches):
        raise ValueError("peer-order topology must cover exactly the modeled switches")
    port_pair_by_neighbor_index = {0: {"A": 43, "B": 45}, 1: {"A": 44, "B": 46}}
    edges: dict[tuple[str, str], dict[str, dict[str, str]]] = {}

    for switch_name, peers in topology["peer_order"].items():
        if switch_name not in parsed_switches or len(peers) != 2 or len(set(peers)) != 2:
            raise ValueError(f"{switch_name}: expected two configured core peers")
        for peer_index, peer_name in enumerate(peers):
            if peer_name == switch_name:
                raise ValueError(f"{switch_name}: a core switch cannot be its own peer")
            if peer_name not in parsed_switches:
                raise ValueError(f"{switch_name}: peer {peer_name} is not a configured switch")
            reverse_peers = topology["peer_order"].get(peer_name, [])
            if len(reverse_peers) != 2 or switch_name not in reverse_peers:
                raise ValueError(
                    f"{switch_name}: peer {peer_name} does not list the reciprocal link"
                )
            if reverse_peers.index(switch_name) != peer_index:
                raise ValueError(
                    f"{switch_name}: peer order for {peer_name} does not match "
                    "the reciprocal link"
                )
            for role, port_number in port_pair_by_neighbor_index[peer_index].items():
                local = _find_port(
                    parsed_switches[switch_name],
                    port_number,
                    role_vlans[role],
                    role,
                )
                remote = _find_port(
                    parsed_switches[peer_name],
                    port_number,
                    role_vlans[role],
                    role,
                )
                local_hostname = parsed_switches[switch_name].hostname
                remote_hostname = parsed_switches[peer_name].hostname
                if not local_hostname or not remote_hostname:
                    raise ValueError("core switch configs must define hostnames")
                left = (local_hostname, local.name)
                right = (remote_hostname, remote.name)
                key = tuple(sorted((f"{left[0]}|{left[1]}", f"{right[0]}|{right[1]}")))
                edge = {
                    "node1": {"hostname": left[0], "interfaceName": left[1]},
                    "node2": {"hostname": right[0], "interfaceName": right[1]},
                }
                previous = edges.get(key)
                if previous is not None and previous != edge:
                    reverse = {
                        "node1": edge["node2"],
                        "node2": edge["node1"],
                    }
                    if previous != reverse:
                        raise ValueError(f"conflicting peer mapping for {left} and {right}")
                else:
                    edges[key] = edge

    return list(edges.values())


def _enabled_access_interface(parsed: CiscoConfig, vlan_id: int) -> Interface:
    candidates = sorted(
        (
            interface
            for interface in parsed.interfaces.values()
            if interface.mode == "access"
            and interface.access_vlan == vlan_id
            and not interface.shutdown
        ),
        key=lambda interface: interface.name,
    )
    if not candidates:
        raise ValueError(f"{parsed.hostname}: no enabled access port for VLAN {vlan_id}")
    return candidates[0]


def _host_address(vlan_id: int, switch_index: int, last_octet_base: int) -> tuple[str, str]:
    suffix = last_octet_base + switch_index
    if suffix >= 254:
        raise ValueError("synthetic host address range overlaps the gateway or broadcast address")
    if vlan_id == 2:
        raise ValueError("VLAN 2 uses the configured switch management addresses")
    return f"10.10.{vlan_id}.{suffix}/24", f"10.10.{vlan_id}.254"


def build_snapshot(
    root: Path,
    snapshot: Path,
    event_policy: dict[str, Any],
    topology: dict[str, Any],
    router_config_root: Path,
) -> tuple[dict[str, str], dict[int, list[str]], int]:
    configs_dir = snapshot / "configs"
    hosts_dir = snapshot / "hosts"
    batfish_dir = snapshot / "batfish"
    configs_dir.mkdir(parents=True)
    hosts_dir.mkdir(parents=True)
    batfish_dir.mkdir(parents=True)

    parsed_switches: dict[str, CiscoConfig] = {}
    expected_files: dict[str, str] = {}
    access_ports: dict[tuple[str, int], Interface] = {}
    for switch in event_policy["switches"]:
        source = root / Path(switch["config"])
        if not source.is_file():
            raise FileNotFoundError(f"missing event config for {switch['name']}: {source}")
        text = source.read_text(encoding="utf-8", errors="replace")
        parsed = parse_cisco(text, switch["config"])
        if parsed.hostname != switch["hostname"]:
            raise ValueError(
                f"{switch['name']}: expected hostname {switch['hostname']}, "
                f"found {parsed.hostname}"
            )
        parsed_switches[switch["name"]] = parsed
        destination_name = f"{switch['hostname']}.cfg"
        shutil.copyfile(source, configs_dir / destination_name)
        expected_files[destination_name] = switch["hostname"]

        for vlan_id in event_policy["required_vlans"]:
            if vlan_id != 2:
                access_ports[(switch["name"], vlan_id)] = _enabled_access_interface(
                    parsed, int(vlan_id)
                )

    core_edges = build_core_links(topology, parsed_switches)
    all_edges = list(core_edges)
    probe_addresses: dict[int, list[str]] = {}
    last_octet_base = int(topology["synthetic_host_last_octet_base"])

    for switch_index, switch in enumerate(event_policy["switches"], start=1):
        switch_name = switch["name"]
        if 2 in event_policy["required_vlans"]:
            probe_addresses.setdefault(2, []).append(switch["management_ip"])
        for vlan_id in event_policy["required_vlans"]:
            vlan_id = int(vlan_id)
            if vlan_id == 2:
                continue
            interface = access_ports[(switch_name, vlan_id)]
            prefix, gateway = _host_address(vlan_id, switch_index, last_octet_base)
            address = prefix.split("/", maxsplit=1)[0]
            probe_name = f"probe-{switch_name}-vlan-{vlan_id}"
            host = {
                "hostname": probe_name,
                "hostInterfaces": {
                    "eth0": {
                        "name": "eth0",
                        "prefix": prefix,
                        "gateway": gateway,
                    }
                },
            }
            host_path = hosts_dir / f"{probe_name}.json"
            host_path.write_text(json.dumps(host, indent=2) + "\n", encoding="utf-8")
            all_edges.append(
                {
                    "node1": {"hostname": probe_name, "interfaceName": "eth0"},
                    "node2": {
                        "hostname": parsed_switches[switch_name].hostname or "",
                        "interfaceName": interface.name,
                    },
                }
            )
            probe_addresses.setdefault(vlan_id, []).append(address)

    router_source = router_config_root / "validation" / "router_proxy.cfg"
    if not router_source.is_file():
        raise FileNotFoundError(f"missing sanitized router proxy: {router_source}")
    router_text = router_source.read_text(encoding="utf-8", errors="replace")
    router_parsed = parse_cisco(router_text, "validation/router_proxy.cfg")
    router_name = "bts-fw26-router-proxy"
    if router_parsed.hostname != router_name:
        raise ValueError(f"router proxy hostname must be {router_name}")
    for link in topology["router_links"]:
        if link["router_interface"] not in router_parsed.interfaces:
            raise ValueError(
                f"router proxy is missing physical interface {link['router_interface']}"
            )
    a_vlans = set(topology["a_vlans"])
    b_vlans = set(topology["b_vlans"])
    for vlan_id in event_policy["required_vlans"]:
        vlan_id = int(vlan_id)
        is_a = vlan_id in a_vlans
        is_b = vlan_id in b_vlans
        if is_a == is_b:
            raise ValueError(f"VLAN {vlan_id} must belong to exactly one router trunk role")
        if is_a:
            role = "A"
        else:
            role = "B"
        router_interface = f"GigabitEthernet0/{0 if role == 'A' else 1}.{vlan_id}"
        if router_interface not in router_parsed.interfaces:
            raise ValueError(f"router proxy is missing VLAN {vlan_id}")

    router_destination = configs_dir / f"{router_name}.cfg"
    shutil.copyfile(router_source, router_destination)
    expected_files[router_destination.name] = router_name

    for link in topology["router_links"]:
        switch = link["switch"]
        switch_interface = link["switch_interface"]
        parsed = parsed_switches[switch]
        interface = parsed.interfaces.get(switch_interface)
        if interface is None:
            raise ValueError(f"{switch}: missing router-facing interface {switch_interface}")
        role = link["role"]
        allowed = set(parsed.vlans) if interface.allowed_vlans is None else interface.allowed_vlans
        if (
            interface.mode != "trunk"
            or interface.shutdown
            or allowed != set(topology[f"{role.lower()}_vlans"])
        ):
            raise ValueError(
                f"{switch}[{switch_interface}] does not match the router's {role} trunk VLAN set"
            )
        all_edges.append(
            {
                "node1": {
                    "hostname": router_name,
                    "interfaceName": link["router_interface"],
                },
                "node2": {
                    "hostname": parsed.hostname or "",
                    "interfaceName": switch_interface,
                },
            }
        )

    layer1_path = batfish_dir / "layer1_topology.json"
    layer1_path.write_text(
        json.dumps({"edges": all_edges}, indent=2) + "\n",
        encoding="utf-8",
    )
    return expected_files, probe_addresses, len(all_edges)


def _check_parse_and_vlans(
    bf: Any,
    event_policy: dict[str, Any],
    expected_files: dict[str, str],
) -> bool:
    parse_status = bf.q.fileParseStatus().answer(snapshot="candidate").frame()
    status_by_file = {
        Path(str(row["File_Name"])).name: str(row["Status"]).upper()
        for _, row in parse_status.iterrows()
    }
    failed = [
        name
        for name in expected_files
        if status_by_file.get(name, "MISSING") == "FAILED"
    ]
    missing = [name for name in expected_files if name not in status_by_file]
    if missing or failed:
        print(
            "ERROR: Batfish failed to model expected configs "
            f"(missing={len(missing)}, failed={len(failed)})."
        )
        return False
    for name, hostname in expected_files.items():
        status = status_by_file[name]
        print(f"Batfish parse: {hostname}: {status}")
        if status != "PASSED":
            print(
                f"::warning file={name}::Batfish reports {status}; inspect parser warnings "
                "before relying on model results."
            )

    vlan_properties = bf.q.switchedVlanProperties().answer(snapshot="candidate").frame()
    modeled: dict[str, set[int]] = {}
    for _, row in vlan_properties.iterrows():
        node = str(row["Node"])
        try:
            vlan_id = int(row["VLAN_ID"])
        except (TypeError, ValueError):
            continue
        modeled.setdefault(node, set()).add(vlan_id)

    missing_vlans = [
        (switch["hostname"], int(vlan_id))
        for switch in event_policy["switches"]
        for vlan_id in event_policy["required_vlans"]
        if int(vlan_id) not in modeled.get(switch["hostname"], set())
    ]
    if missing_vlans:
        print(f"ERROR: Batfish did not model {len(missing_vlans)} expected switch/VLAN pairs.")
        for node, vlan_id in missing_vlans:
            print(f"::error title=Batfish VLAN model::{node} is missing VLAN {vlan_id}")
        return False
    return True


def _check_layer1_edges(bf: Any, expected_edge_count: int) -> bool:
    edges = bf.q.userProvidedLayer1Edges().answer(snapshot="candidate").frame()
    if len(edges) != expected_edge_count:
        print(
            f"::error title=Batfish topology::Expected {expected_edge_count} supplied "
            f"Layer-1 edges but Batfish loaded {len(edges)}."
        )
        return False
    interface_properties = (
        bf.q.interfaceProperties()
        .answer(snapshot="candidate")
        .frame()
    )
    modeled_interfaces = {
        str(row["Interface"]): row
        for _, row in interface_properties.iterrows()
    }
    inactive_endpoints = sorted(
        {
            str(endpoint)
            for _, edge in edges.iterrows()
            for endpoint in (edge["Interface"], edge["Remote_Interface"])
            if str(endpoint) not in modeled_interfaces
            or not bool(modeled_interfaces[str(endpoint)]["Active"])
        }
    )
    if inactive_endpoints:
        print(
            f"::error title=Batfish topology::{len(inactive_endpoints)} supplied "
            "Layer-1 endpoints are missing or inactive in Batfish's model."
        )
        for endpoint in inactive_endpoints[:10]:
            print(f"  Missing or inactive endpoint: {endpoint}")
        return False
    invalid_probe_ports = []
    for _, edge in edges.iterrows():
        endpoints = (str(edge["Interface"]), str(edge["Remote_Interface"]))
        probe_interface = next(
            (endpoint for endpoint in endpoints if endpoint.startswith("probe-")),
            None,
        )
        if probe_interface is None:
            continue
        switch_interface = next(
            endpoint for endpoint in endpoints if endpoint != probe_interface
        )
        vlan_text = (
            probe_interface.rsplit("-vlan-", maxsplit=1)[-1]
            .split("[", maxsplit=1)[0]
        )
        port = modeled_interfaces[switch_interface]
        try:
            access_vlan = int(port["Access_VLAN"])
        except (TypeError, ValueError):
            access_vlan = None
        if (
            str(port["Switchport_Mode"]).lower() != "access"
            or access_vlan != int(vlan_text)
        ):
            invalid_probe_ports.append(
                f"{switch_interface}: expected access VLAN {vlan_text}, "
                f"found mode={port['Switchport_Mode']}, VLAN={port['Access_VLAN']}"
            )
    if invalid_probe_ports:
        print(
            f"::error title=Batfish topology::{len(invalid_probe_ports)} synthetic "
            "probe links do not terminate on the expected access VLAN."
        )
        for port in invalid_probe_ports[:10]:
            print(f"  {port}")
        return False
    print(f"Batfish topology: loaded {len(edges)} inferred Layer-1 edges.")
    return True


def _vlan_start_location(vlan_id: int) -> str:
    if vlan_id == 2:
        return "@enter(/bts-cisco-.*/[Vlan2])"
    return f"@enter(/probe-.*-vlan-{vlan_id}/[eth0])"


def _check_same_vlan_reachability(
    bf: Any,
    probe_addresses: dict[int, list[str]],
) -> bool:
    from pybatfish.datamodel import HeaderConstraints, PathConstraints

    passed = True
    for vlan_id, addresses in sorted(probe_addresses.items()):
        address_specifier = ",".join(addresses)
        failures = (
            bf.q.reachability(
                pathConstraints=PathConstraints(
                    startLocation=_vlan_start_location(vlan_id)
                ),
                headers=HeaderConstraints(
                    srcIps=address_specifier,
                    dstIps=address_specifier,
                    ipProtocols="ICMP",
                    icmpTypes="8",
                    icmpCodes="0",
                ),
                actions="FAILURE",
                maxTraces=20,
            )
            .answer(snapshot="candidate")
            .frame()
        )
        if failures.empty:
            print(
                f"Batfish same-VLAN ICMP echo reachability: VLAN {vlan_id}: "
                f"{len(addresses)} modeled endpoints have no failure traces."
            )
            continue
        passed = False
        print(
            f"::error title=Batfish ICMP reachability::VLAN {vlan_id} has at least "
            f"{len(failures)} failing reachability examples."
        )
        example = failures.iloc[0]
        print(f"  Example failing flow: {example['Flow']}")
        traces = example["Traces"]
        if traces:
            print(f"  Example failure trace: {traces[0]}")
    return passed


def _report_baseline_changes(
    bf: Any,
    candidate_addresses: dict[int, list[str]],
    baseline_addresses: dict[int, list[str]],
) -> None:
    from pybatfish.datamodel import HeaderConstraints, PathConstraints

    addresses = sorted(
        {
            address
            for vlan_addresses in (*candidate_addresses.values(), *baseline_addresses.values())
            for address in vlan_addresses
        }
    )
    vlan_ids = set(candidate_addresses) | set(baseline_addresses)
    start_locations = ",".join(
        _vlan_start_location(vlan_id) for vlan_id in sorted(vlan_ids)
    )
    changes = (
        bf.q.differentialReachability(
            pathConstraints=PathConstraints(startLocation=start_locations),
            headers=HeaderConstraints(
                srcIps=",".join(addresses),
                dstIps=",".join(addresses),
            ),
            maxTraces=20,
        )
        .answer(snapshot="candidate", reference_snapshot="baseline")
        .frame()
    )
    if changes.empty:
        print("Batfish baseline comparison: no modeled reachability changes.")
    else:
        print(
            f"::warning::Batfish baseline comparison found {len(changes)} "
            "reachability-change examples; review before merging."
        )


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    event_policy_path = root / "validation" / "event_assertions.json"
    topology_path = root / "validation" / "reachability_topology.json"
    event_policy = json.loads(event_policy_path.read_text(encoding="utf-8"))
    topology = json.loads(topology_path.read_text(encoding="utf-8"))
    host = os.environ.get("BATFISH_HOST", "127.0.0.1")
    wait_for_service(host)

    baseline_root_value = os.environ.get("BATFISH_BASELINE_DIR")
    baseline_root = Path(baseline_root_value) if baseline_root_value else None
    with tempfile.TemporaryDirectory(prefix="fw26-batfish-") as temp_dir:
        snapshot_root = Path(temp_dir)
        candidate_dir = snapshot_root / "candidate"
        candidate_expected, candidate_addresses, candidate_edge_count = build_snapshot(
            root,
            candidate_dir,
            event_policy,
            topology,
            root,
        )
        baseline_addresses: dict[int, list[str]] = {}
        baseline_available = baseline_root is not None and baseline_root.is_dir()
        if baseline_available:
            baseline_event_path = baseline_root / "validation" / "event_assertions.json"
            baseline_topology_path = baseline_root / "validation" / "reachability_topology.json"
            baseline_event_policy = (
                json.loads(baseline_event_path.read_text(encoding="utf-8"))
                if baseline_event_path.is_file()
                else event_policy
            )
            baseline_topology = (
                json.loads(baseline_topology_path.read_text(encoding="utf-8"))
                if baseline_topology_path.is_file()
                else topology
            )
            baseline_proxy_root = (
                baseline_root
                if (baseline_root / "validation" / "router_proxy.cfg").is_file()
                else root
            )
            _, baseline_addresses, _ = build_snapshot(
                baseline_root,
                snapshot_root / "baseline",
                baseline_event_policy,
                baseline_topology,
                baseline_proxy_root,
            )

        from pybatfish.client.session import Session

        bf = Session(host=host)
        bf.set_network(f"{event_policy['event']}-network")
        bf.init_snapshot(str(candidate_dir), name="candidate", overwrite=True)
        if baseline_available:
            bf.init_snapshot(str(snapshot_root / "baseline"), name="baseline", overwrite=True)

        if not _check_parse_and_vlans(bf, event_policy, candidate_expected):
            return 1
        if not _check_layer1_edges(bf, candidate_edge_count):
            return 1
        if not _check_same_vlan_reachability(bf, candidate_addresses):
            return 1
        if baseline_available:
            _report_baseline_changes(bf, candidate_addresses, baseline_addresses)
        else:
            print(
                "Batfish baseline comparison skipped: run on a pull request with "
                "the base snapshot checked out to enable differential analysis."
            )

        init_issues = bf.q.initIssues().answer(snapshot="candidate").frame()
        warnings = bf.q.parseWarning().answer(snapshot="candidate").frame()
        print(
            f"Batfish modeled {len(candidate_expected)} configs, all event VLANs, "
            f"and {sum(map(len, candidate_addresses.values()))} reachability probes. "
            f"Snapshot initialization issues: {len(init_issues)}; parser warnings: {len(warnings)}."
        )
        if not init_issues.empty or not warnings.empty:
            print(
                "::warning::Batfish reported initialization or parser warnings. "
                "Raw config lines are intentionally omitted from CI output."
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
