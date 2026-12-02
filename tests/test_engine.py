"""Unit tests for the path engine. Run: python3 -m unittest discover -s tests"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vpcpath.engine import explain, find_blocking_rule, list_reachable_peers  # noqa: E402
from vpcpath.fixtures import load  # noqa: E402

TOPOLOGY = load(ROOT / "evals" / "scenarios" / "demo-network.json")


class AllowCase(unittest.TestCase):
    def test_https_edge_to_api(self):
        result = explain(TOPOLOGY, "10.0.4.12", "10.5.1.20", 443)
        self.assertEqual(result["verdict"], "allow")
        self.assertIsNone(result["blocked_by"])

    def test_every_hop_is_recorded(self):
        result = explain(TOPOLOGY, "10.0.4.12", "10.5.1.20", 443)
        layers = [h["layer"] for h in result["hops"]]
        for expected in ("source", "security_group", "network_acl", "route", "peering"):
            self.assertIn(expected, layers)


class DenyCase(unittest.TestCase):
    def test_missing_security_group_port(self):
        result = explain(TOPOLOGY, "10.0.4.12", "10.5.1.20", 5432)
        self.assertEqual(result["verdict"], "deny")
        self.assertEqual(result["blocked_by"]["layer"], "security_group")
        self.assertEqual(result["blocked_by"]["id"], "sg-api")

    def test_ephemeral_return_blocked(self):
        result = find_blocking_rule(TOPOLOGY, "10.0.4.12", "10.5.2.30", 443)
        self.assertFalse(result["allowed"])
        self.assertEqual(result["blocked_by"]["id"], "acl-app-b")

    def test_private_address_routed_to_igw(self):
        result = find_blocking_rule(TOPOLOGY, "10.0.4.12", "10.7.1.10", 443)
        self.assertFalse(result["allowed"])
        self.assertEqual(result["blocked_by"]["layer"], "route")


class PeerListing(unittest.TestCase):
    def test_lists_known_enis_with_verdicts(self):
        rows = list_reachable_peers(TOPOLOGY, "10.0.4.12", 443)
        by_ip = {r["ip"]: r for r in rows}
        self.assertTrue(by_ip["10.5.1.20"]["reachable"])
        self.assertFalse(by_ip["10.5.2.30"]["reachable"])
        self.assertEqual(by_ip["10.5.2.30"]["blocked_by"], "acl-app-b")


if __name__ == "__main__":
    unittest.main()
