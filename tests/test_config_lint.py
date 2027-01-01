import json
import tempfile
import unittest
from pathlib import Path

from scripts.config_lint import (
    lint_hp,
    parse_cisco,
    parse_hp_port_list,
    parse_vlan_list,
    run,
)


class VlanListTests(unittest.TestCase):
    def test_expands_vlan_ranges_and_lists(self):
        self.assertEqual(
            parse_vlan_list("2,34,100-102,201", set()),
            {2, 34, 100, 101, 102, 201},
        )

    def test_rejects_invalid_vlan_range(self):
        with self.assertRaises(ValueError):
            parse_vlan_list("100-99", set())


class CiscoLintTests(unittest.TestCase):
    def test_finds_undefined_access_vlan(self):
        parsed = parse_cisco(
            "hostname edge\n"
            "vlan 2\n"
            "interface GigabitEthernet1/0/1\n"
            " switchport mode access\n"
            " switchport access vlan 3\n",
            "edge.cfg",
        )
        self.assertIn("IOS009", {item.code for item in parsed.diagnostics})

    def test_tracks_enabled_access_and_allowed_trunk_vlans(self):
        parsed = parse_cisco(
            "hostname edge\n"
            "vlan 2\n"
            "vlan 100\n"
            "interface GigabitEthernet1/0/1\n"
            " switchport mode access\n"
            " switchport access vlan 100\n"
            "interface TenGigabitEthernet1/1/1\n"
            " switchport mode trunk\n"
            " switchport trunk allowed vlan 2,100\n",
            "edge.cfg",
        )
        self.assertEqual(parsed.interfaces["GigabitEthernet1/0/1"].access_vlan, 100)
        self.assertEqual(
            parsed.interfaces["TenGigabitEthernet1/1/1"].allowed_vlans,
            {2, 100},
        )
        self.assertEqual(parsed.diagnostics, [])

    def test_trunk_add_and_remove_update_the_default_allowed_set(self):
        parsed = parse_cisco(
            "hostname edge\n"
            "vlan 2\n"
            "vlan 100\n"
            "interface TenGigabitEthernet1/1/1\n"
            " switchport mode trunk\n"
            " switchport trunk allowed vlan add 100\n"
            "interface TenGigabitEthernet1/1/2\n"
            " switchport mode trunk\n"
            " switchport trunk allowed vlan remove 2\n",
            "edge.cfg",
        )
        self.assertEqual(
            parsed.interfaces["TenGigabitEthernet1/1/1"].allowed_vlans,
            {2, 100},
        )
        self.assertEqual(
            parsed.interfaces["TenGigabitEthernet1/1/2"].allowed_vlans,
            {100},
        )

    def test_ssid_vlan_is_not_treated_as_a_global_vlan_declaration(self):
        parsed = parse_cisco(
            "hostname access-point\n"
            "dot11 ssid event-wifi\n"
            " vlan 60\n"
            "interface Dot11Radio0\n",
            "access-point.cfg",
        )
        self.assertEqual(parsed.vlans, {})


class HpLintTests(unittest.TestCase):
    def test_rejects_port_untagged_in_multiple_vlans(self):
        diagnostics = lint_hp(
            'hostname "switch"\n'
            "vlan 1\n"
            " untagged 1-2\n"
            " exit\n"
            "vlan 2\n"
            " untagged 2\n"
            " exit\n",
            "switch.txt",
        )
        self.assertIn("HP006", {item.code for item in diagnostics})

    def test_expands_hp_port_ranges(self):
        self.assertEqual(parse_hp_port_list("1-2,9-10"), {1, 2, 9, 10})


class EventAssertionTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        config_dir = self.root / "bts_touring_rack_switches_tidy_configs_2024"
        config_dir.mkdir()
        self.config_path = config_dir / "edge.txt"
        self.policy_path = self.root / "event.json"
        self.policy = {
            "required_vlans": [2, 100],
            "minimum_access_ports_per_vlan": 1,
            "switches": [
                {
                    "name": "edge",
                    "hostname": "edge",
                    "config": "bts_touring_rack_switches_tidy_configs_2024/edge.txt",
                    "management_ip": "10.0.2.1",
                }
            ],
        }
        self.policy_path.write_text(json.dumps(self.policy), encoding="utf-8")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_event_switch_passes_when_vlans_access_ports_and_trunk_are_present(self):
        self.config_path.write_text(
            "hostname edge\n"
            "vlan 2\n"
            "vlan 100\n"
            "interface Vlan2\n"
            " ip address 10.0.2.1 255.255.0.0\n"
            "interface GigabitEthernet1/0/1\n"
            " switchport mode access\n"
            " switchport access vlan 2\n"
            "interface GigabitEthernet1/0/2\n"
            " switchport mode access\n"
            " switchport access vlan 100\n"
            "interface TenGigabitEthernet1/1/1\n"
            " switchport mode trunk\n"
            " switchport trunk allowed vlan 2,100\n",
            encoding="utf-8",
        )
        diagnostics, recognized = run(self.root, self.policy_path)
        self.assertEqual(recognized, 1)
        self.assertEqual(diagnostics, [])

    def test_event_switch_fails_when_vlan_port_is_not_explicitly_access(self):
        self.config_path.write_text(
            "hostname edge\n"
            "vlan 2\n"
            "vlan 100\n"
            "interface Vlan2\n"
            " ip address 10.0.2.1 255.255.0.0\n"
            "interface GigabitEthernet1/0/1\n"
            " switchport mode access\n"
            " switchport access vlan 2\n"
            "interface GigabitEthernet1/0/2\n"
            " switchport access vlan 100\n"
            "interface TenGigabitEthernet1/1/1\n"
            " switchport mode trunk\n"
            " switchport trunk allowed vlan 2,100\n",
            encoding="utf-8",
        )
        diagnostics, _ = run(self.root, self.policy_path)
        self.assertIn("EVT005", {item.code for item in diagnostics})


if __name__ == "__main__":
    unittest.main()
