"""Load a topology from JSON: fixtures for the demo, saved captures for replay."""

from __future__ import annotations

import json
from pathlib import Path

from .model import (Eni, NetworkAcl, Peering, PortRange, Route, RouteTable,
                    Rule, SecurityGroup, Subnet, Topology, Vpc)

FIXTURE_DIR = Path(__file__).parent.parent.parent / "evals" / "scenarios"


def _ports(data: dict | None, default_protocol: str = "tcp") -> PortRange:
    data = data or {}
    return PortRange(protocol=str(data.get("protocol", default_protocol)),
                     from_port=int(data.get("from", 0)),
                     to_port=int(data.get("to", 65535)))


def _rules(items) -> list[Rule]:
    out = []
    for item in items or []:
        # fixtures may nest the window under "ports" (ACL style) or put
        # from/to/protocol on the rule itself (SG style); accept both.
        window = item.get("ports") or {k: item[k] for k in ("from", "to", "protocol")
                                       if k in item}
        out.append(Rule(cidr=item.get("cidr", ""),
                        peer_group=item.get("peer_group", ""),
                        ports=_ports(window),
                        action=item.get("action", "allow"),
                        rule_number=int(item.get("rule", 0)),
                        description=item.get("description", "")))
    return out


def topology_from_dict(data: dict) -> Topology:
    topology = Topology(name=data.get("name", "unnamed"))
    for v in data.get("vpcs", []):
        topology.vpcs.append(Vpc(id=v["id"], cidr=v["cidr"],
                                 subnets=[Subnet(id=s["id"], cidr=s["cidr"],
                                                 route_table=s["route_table"],
                                                 nacl=s["nacl"])
                                          for s in v.get("subnets", [])]))
    for e in data.get("enis", []):
        topology.enis.append(Eni(id=e["id"], vpc=e["vpc"], subnet=e["subnet"],
                                 private_ip=e["private_ip"],
                                 security_groups=e.get("security_groups", [])))
    for s in data.get("security_groups", []):
        topology.security_groups.append(
            SecurityGroup(id=s["id"], name=s.get("name", ""),
                          ingress=_rules(s.get("ingress")),
                          egress=_rules(s.get("egress"))))
    for a in data.get("network_acls", []):
        topology.network_acls.append(
            NetworkAcl(id=a["id"], ingress=_rules(a.get("ingress")),
                       egress=_rules(a.get("egress"))))
    for r in data.get("route_tables", []):
        topology.route_tables.append(
            RouteTable(id=r["id"],
                       routes=[Route(destination=x["destination"], target=x["target"])
                               for x in r.get("routes", [])]))
    for p in data.get("peerings", []):
        topology.peerings.append(Peering(id=p["id"], vpc_a=p["vpc_a"], vpc_b=p["vpc_b"]))
    topology.internet_gateways = data.get("internet_gateways", [])
    return topology


def load(path: str | Path) -> Topology:
    return topology_from_dict(json.loads(Path(path).read_text()))


def load_fixture(name: str) -> Topology:
    return load(FIXTURE_DIR / name)
