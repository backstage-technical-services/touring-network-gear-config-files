import json
import tempfile
import unittest
from pathlib import Path

from scripts.batfish_model import build_core_links, build_snapshot
from scripts.config_lint import parse_cisco


class BatfishTopologyTests(unittest.TestCase):
    def setUp(self):
        self.topology = {
            "a_vlans": [2, 100],
            "b_vlans": [50],
            "peer_order": {
                "s1": ["s2", "s6"],
                "s2": ["s1", "s3"],
                "s3": ["s4", "s2"],
                "s4": ["s3", "s5"],
                "s5": ["s6", "s4"],
                "s6": ["s5", "s1"],
            },
        }
        self.switches = {
            name: parse_cisco(self._config(name), f"{name}.cfg")
            for name in self.topology["peer_order"]
        }

    @staticmethod
    def _config(hostname, wrong_a_vlan=False):
        a_vlans = "2,100" if not wrong_a_vlan else "2,50,100"
        lines = [f"hostname {hostname}", "vlan 2", "vlan 50", "vlan 100"]
        for port, vlans in ((43, a_vlans), (44, "2,100"), (45, "50"), (46, "50")):
            lines.extend(
                [
                    f"interface GigabitEthernet1/0/{port}",
                    " switchport mode trunk",
                    f" switchport trunk allowed vlan {vlans}",
                ]
            )
        return "\n".join(lines) + "\n"

    def test_builds_paired_a_and_b_links_for_each_peer(self):
        edges = build_core_links(self.topology, self.switches)

        self.assertEqual(len(edges), 12)
        edge_interfaces = {
            frozenset(
                (
                    (edge["node1"]["hostname"], edge["node1"]["interfaceName"]),
                    (edge["node2"]["hostname"], edge["node2"]["interfaceName"]),
                )
            )
            for edge in edges
        }
        self.assertIn(
            frozenset(
                (
                    ("s1", "GigabitEthernet1/0/43"),
                    ("s2", "GigabitEthernet1/0/43"),
                )
            ),
            edge_interfaces,
        )
        self.assertIn(
            frozenset(
                (
                    ("s1", "GigabitEthernet1/0/45"),
                    ("s2", "GigabitEthernet1/0/45"),
                )
            ),
            edge_interfaces,
        )

    def test_uses_config_hostnames_for_core_link_endpoints(self):
        switches = {
            name: parse_cisco(self._config(f"bts-{name}"), f"{name}.cfg")
            for name in self.topology["peer_order"]
        }

        edges = build_core_links(self.topology, switches)
        edge_interfaces = {
            frozenset(
                (
                    (edge["node1"]["hostname"], edge["node1"]["interfaceName"]),
                    (edge["node2"]["hostname"], edge["node2"]["interfaceName"]),
                )
            )
            for edge in edges
        }

        self.assertIn(
            frozenset(
                (
                    ("bts-s1", "GigabitEthernet1/0/43"),
                    ("bts-s2", "GigabitEthernet1/0/43"),
                )
            ),
            edge_interfaces,
        )

    def test_rejects_trunk_with_unexpected_vlan_role(self):
        self.switches["s1"] = parse_cisco(
            self._config("s1", wrong_a_vlan=True),
            "s1.cfg",
        )

        with self.assertRaisesRegex(ValueError, "does not match the enabled A trunk"):
            build_core_links(self.topology, self.switches)

    def test_rejects_inconsistent_peer_order(self):
        self.topology["peer_order"]["s2"] = ["s3", "s1"]

        with self.assertRaisesRegex(ValueError, "peer order .* does not match"):
            build_core_links(self.topology, self.switches)

    def test_build_snapshot_adds_synthetic_vlan_probes(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            switch_dir = root / "switches"
            switch_dir.mkdir()
            switches = []
            for index in range(1, 7):
                name = f"s{index}"
                config = self._config(name).replace(
                    "vlan 2\nvlan 50\nvlan 100",
                    "vlan 2\nvlan 50\nvlan 100\n"
                    "interface Vlan2\n ip address 10.0.2."
                    f"{index} 255.255.0.0",
                )
                config += (
                    "interface GigabitEthernet1/0/1\n"
                    " switchport mode access\n"
                    " switchport access vlan 2\n"
                    "interface GigabitEthernet1/0/2\n"
                    " switchport mode access\n"
                    " switchport access vlan 100\n"
                )
                config_path = switch_dir / f"{name}.cfg"
                config_path.write_text(config, encoding="utf-8")
                switches.append(
                    {
                        "name": name,
                        "hostname": name,
                        "config": f"switches/{name}.cfg",
                        "management_ip": f"10.0.2.{index}",
                    }
                )

            validation_dir = root / "validation"
            validation_dir.mkdir()
            (validation_dir / "router_proxy.cfg").write_text(
                "hostname bts-fw26-router-proxy\n"
                "interface GigabitEthernet0/0\n"
                "interface GigabitEthernet0/0.2\n"
                "interface GigabitEthernet0/0.100\n",
                encoding="utf-8",
            )
            event_policy = {
                "required_vlans": [2, 100],
                "switches": switches,
            }
            topology = {
                **self.topology,
                "router_links": [],
                "synthetic_host_last_octet_base": 240,
            }
            snapshot = root / "snapshot"

            expected_files, addresses, edge_count = build_snapshot(
                root,
                snapshot,
                event_policy,
                topology,
                root,
            )

            self.assertEqual(len(expected_files), 7)
            self.assertEqual(edge_count, 24)
            self.assertEqual(addresses[2][0], "10.0.2.241")
            self.assertEqual(addresses[100][0], "10.10.100.241")
            management_probe = json.loads(
                (snapshot / "hosts" / "probe-s1-vlan-2.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(
                management_probe["hostInterfaces"]["eth0"]["prefix"],
                "10.0.2.241/16",
            )
            self.assertEqual(
                management_probe["hostInterfaces"]["eth0"]["gateway"],
                "10.0.2.254",
            )
            host = json.loads(
                (snapshot / "hosts" / "probe-s1-vlan-100.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(
                host["hostInterfaces"]["eth0"]["prefix"],
                "10.10.100.241/24",
            )
            self.assertEqual(
                host["hostInterfaces"]["eth0"]["gateway"],
                "10.10.100.254",
            )


if __name__ == "__main__":
    unittest.main()
