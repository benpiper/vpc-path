"""Data shapes for a captured VPC topology.

The engine never calls AWS directly; it works on this structure so the same code
runs against live accounts, saved corpora and the public demo fixtures.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class PortRange:
    """A rule's port window. Protocol 'all' ignores the numbers."""

    protocol: str = "tcp"
    from_port: int = 0
    to_port: int = 65535

    def covers(self, protocol: str, port: int) -> bool:
        if self.protocol == "-1" or self.protocol == "all":
            return True
        if protocol and self.protocol != protocol:
            return False
        return self.from_port <= port <= self.to_port


@dataclass
class Rule:
    """One entry: a CIDR (or another SG) plus an optional port window."""

    cidr: str = ""
    peer_group: str = ""          # security-group reference instead of a CIDR
    ports: PortRange = field(default_factory=PortRange)
    action: str = "allow"         # NACLs use allow/deny, SGs are allow-only
    rule_number: int = 0
    description: str = ""


@dataclass
class SecurityGroup:
    id: str
    name: str = ""
    ingress: list[Rule] = field(default_factory=list)
    egress: list[Rule] = field(default_factory=list)


@dataclass
class NetworkAcl:
    id: str
    ingress: list[Rule] = field(default_factory=list)   # evaluated in rule_number order
    egress: list[Rule] = field(default_factory=list)


@dataclass
class Route:
    destination: str
    target: str                    # local, igw-*, pcx-*, nat-*, tgw-*


@dataclass
class RouteTable:
    id: str
    routes: list[Route] = field(default_factory=list)


@dataclass
class Subnet:
    id: str
    cidr: str
    route_table: str
    nacl: str


@dataclass
class Vpc:
    id: str
    cidr: str
    subnets: list[Subnet] = field(default_factory=list)


@dataclass
class Eni:
    id: str
    vpc: str
    subnet: str
    private_ip: str
    security_groups: list[str] = field(default_factory=list)


@dataclass
class Peering:
    id: str
    vpc_a: str
    vpc_b: str


@dataclass
class Topology:
    name: str
    vpcs: list[Vpc] = field(default_factory=list)
    enis: list[Eni] = field(default_factory=list)
    security_groups: list[SecurityGroup] = field(default_factory=list)
    network_acls: list[NetworkAcl] = field(default_factory=list)
    route_tables: list[RouteTable] = field(default_factory=list)
    peerings: list[Peering] = field(default_factory=list)
    internet_gateways: list[str] = field(default_factory=list)

    # -- lookups ---------------------------------------------------------
    def vpc(self, vpc_id: str) -> Optional[Vpc]:
        return next((v for v in self.vpcs if v.id == vpc_id), None)

    def subnet(self, subnet_id: str) -> Optional[Subnet]:
        for vpc in self.vpcs:
            for subnet in vpc.subnets:
                if subnet.id == subnet_id:
                    return subnet
        return None

    def sg(self, sg_id: str) -> Optional[SecurityGroup]:
        return next((s for s in self.security_groups if s.id == sg_id), None)

    def nacl(self, nacl_id: str) -> Optional[NetworkAcl]:
        return next((n for n in self.network_acls if n.id == nacl_id), None)

    def route_table(self, rtb_id: str) -> Optional[RouteTable]:
        return next((r for r in self.route_tables if r.id == rtb_id), None)

    def eni_by_ip(self, ip: str) -> Optional[Eni]:
        return next((e for e in self.enis if e.private_ip == ip), None)

    def subnet_of_ip(self, ip: str):
        """Return (vpc, subnet) whose CIDR contains the address, if any."""
        from ipaddress import ip_address, ip_network

        addr = ip_address(ip)
        for vpc in self.vpcs:
            if addr in ip_network(vpc.cidr, strict=False):
                for subnet in vpc.subnets:
                    if addr in ip_network(subnet.cidr, strict=False):
                        return vpc, subnet
                return vpc, None
        return None, None

    def peering_between(self, vpc_a: str, vpc_b: str) -> Optional[Peering]:
        for p in self.peerings:
            if {p.vpc_a, p.vpc_b} == {vpc_a, vpc_b}:
                return p
        return None
