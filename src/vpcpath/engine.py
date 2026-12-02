"""Deterministic path evaluation.

Every check returns a hop so the answer is explainable: the first deny wins and
becomes the verdict. No model is involved, which is why the eval fixtures can
assert exact verdicts.
"""

from __future__ import annotations

from ipaddress import ip_address, ip_network

from .model import Rule, Topology


def _cidr_match(rule: Rule, ip: str, source_groups: list[str]) -> bool:
    if rule.peer_group:
        return rule.peer_group in source_groups
    if not rule.cidr:
        return False
    try:
        return ip_address(ip) in ip_network(rule.cidr, strict=False)
    except ValueError:
        return False


def _sg_allows(group, ip: str, port: int, protocol: str, source_groups: list[str], direction: str):
    """Security groups are allow-only; no match means implicit deny."""
    rules = group.ingress if direction == "ingress" else group.egress
    for rule in rules:
        if _cidr_match(rule, ip, source_groups) and rule.ports.covers(protocol, port):
            return True, rule
    return False, None


def _nacl_allows(acl, ip: str, port: int, protocol: str, source_groups: list[str], direction: str):
    """NACLs are ordered and stateless: first match decides, no match is a deny."""
    rules = acl.ingress if direction == "ingress" else acl.egress
    for rule in sorted(rules, key=lambda r: r.rule_number):
        if _cidr_match(rule, ip, source_groups) and rule.ports.covers(protocol, port):
            return rule.action == "allow", rule
    return False, None


def _route_for(topology: Topology, rtb_id: str, ip: str):
    """Longest-prefix match. Returns (Route, reason)."""
    table = topology.route_table(rtb_id)
    if not table:
        return None, "no route table associated with the subnet"
    best, best_len = None, -1
    for route in table.routes:
        try:
            net = ip_network(route.destination, strict=False)
        except ValueError:
            continue
        if ip_address(ip) in net and net.prefixlen > best_len:
            best, best_len = route, net.prefixlen
    if not best:
        return None, "no route matches the destination address"
    return best, ""


def _hop(step, layer, subject, result, detail):
    return {"step": step, "layer": layer, "subject": subject,
            "result": result, "detail": detail}


def explain(topology: Topology, src_ip: str, dst_ip: str, port: int = 443,
            protocol: str = "tcp") -> dict:
    hops: list[dict] = []

    def deny(layer, subject, detail):
        hops.append(_hop(len(hops) + 1, layer, subject, "deny", detail))
        return {"verdict": "deny",
                "blocked_by": {"layer": layer, "id": subject, "detail": detail},
                "hops": hops}

    src_eni = topology.eni_by_ip(src_ip)
    src_vpc, src_subnet = topology.subnet_of_ip(src_ip)
    if src_eni:
        src_vpc = topology.vpc(src_eni.vpc)
        src_subnet = topology.subnet(src_eni.subnet)
    if not src_subnet:
        return deny("topology", src_ip,
                    "source address is not inside any subnet in this topology")

    src_groups = src_eni.security_groups if src_eni else []
    hops.append(_hop(1, "source", src_subnet.id, "info",
                     f"{src_ip} resolves to {src_eni.id if src_eni else 'an address in ' + src_subnet.id}"
                     f" in {src_vpc.id}, security groups {src_groups or ['none attached']}"))

    dst_eni = topology.eni_by_ip(dst_ip)
    dst_vpc, dst_subnet = topology.subnet_of_ip(dst_ip)
    if dst_eni:
        dst_vpc = topology.vpc(dst_eni.vpc)
        dst_subnet = topology.subnet(dst_eni.subnet)

    # ---- outbound from the source -------------------------------------
    for sg_id in src_groups:
        group = topology.sg(sg_id)
        if not group:
            continue
        ok, rule = _sg_allows(group, dst_ip, port, protocol, src_groups, "egress")
        if not ok:
            return deny("security_group", sg_id,
                        f"no egress rule allows {protocol}/{port} to {dst_ip}")
        hops.append(_hop(len(hops) + 1, "security_group", sg_id, "allow",
                         f"egress allows {protocol}/{port} to {rule.cidr or rule.peer_group}"))

    acl = topology.nacl(src_subnet.nacl)
    if not acl:
        return deny("network_acl", src_subnet.nacl, "subnet has no ACL in this topology")
    ok, rule = _nacl_allows(acl, dst_ip, port, protocol, src_groups, "egress")
    if not ok:
        return deny("network_acl", acl.id,
                    f"egress ACL has no allow rule for {protocol}/{port} to {dst_ip}"
                    + (f" (matched deny rule {rule.rule_number})" if rule else ""))
    hops.append(_hop(len(hops) + 1, "network_acl", acl.id, "allow",
                     f"egress rule {rule.rule_number} allows {protocol}/{port}"))

    route, reason = _route_for(topology, src_subnet.route_table, dst_ip)
    if not route:
        return deny("route", src_subnet.route_table, reason)
    hops.append(_hop(len(hops) + 1, "route", src_subnet.route_table, "info",
                     f"{dst_ip} matches {route.destination} via {route.target}"))

    # ---- destination side ---------------------------------------------
    if dst_subnet and route.target.startswith(("igw-", "nat-")):
        return deny("route", src_subnet.route_table,
                    f"{dst_ip} lives in {dst_vpc.id} but the best route sends it to "
                    f"{route.target}; a route to {dst_vpc.cidr} over a peering or "
                    f"attachment is missing")

    if not dst_subnet:
        if route.target.startswith(("igw-", "nat-")):
            hops.append(_hop(len(hops) + 1, "egress", route.target, "allow",
                             "destination is outside the VPC; egress path exists "
                             "(inbound return traffic is not modelled)"))
            return {"verdict": "allow", "blocked_by": None, "hops": hops}
        return deny("route", route.target,
                    f"destination is outside every VPC and {route.target} is not an egress gateway")

    if src_vpc.id != dst_vpc.id:
        peering = topology.peering_between(src_vpc.id, dst_vpc.id)
        if not peering:
            return deny("peering", f"{src_vpc.id}->{dst_vpc.id}",
                        "the two VPCs have no peering attachment")
        if route.target != peering.id:
            return deny("route", src_subnet.route_table,
                        f"source route for {dst_vpc.cidr} points at {route.target}, "
                        f"expected peering {peering.id}")
        back, back_reason = _route_for(topology, dst_subnet.route_table, src_ip)
        if not back or back.target != peering.id:
            return deny("route", dst_subnet.route_table,
                        "peering needs a route back on the destination side; "
                        + (f"best route is {back.target}" if back else back_reason))
        hops.append(_hop(len(hops) + 1, "peering", peering.id, "allow",
                         f"routes exist in both directions via {peering.id}"))

    dst_groups = dst_eni.security_groups if dst_eni else []
    dst_acl = topology.nacl(dst_subnet.nacl)
    if not dst_acl:
        return deny("network_acl", dst_subnet.nacl, "destination subnet has no ACL in this topology")

    ok, rule = _nacl_allows(dst_acl, src_ip, port, protocol, src_groups, "ingress")
    if not ok:
        return deny("network_acl", dst_acl.id,
                    f"ingress ACL has no allow rule for {protocol}/{port} from {src_ip}"
                    + (f" (matched deny rule {rule.rule_number})" if rule else ""))
    hops.append(_hop(len(hops) + 1, "network_acl", dst_acl.id, "allow",
                     f"ingress rule {rule.rule_number} allows {protocol}/{port}"))

    for sg_id in dst_groups:
        group = topology.sg(sg_id)
        if not group:
            continue
        ok, rule = _sg_allows(group, src_ip, port, protocol, src_groups, "ingress")
        if not ok:
            return deny("security_group", sg_id,
                        f"no ingress rule allows {protocol}/{port} from {src_ip}")
        hops.append(_hop(len(hops) + 1, "security_group", sg_id, "allow",
                         f"ingress allows {protocol}/{port} from "
                         f"{rule.cidr or rule.peer_group}"))

    # ---- return path (stateless ACLs need ephemeral ports open) --------
    src_acl = topology.nacl(src_subnet.nacl)
    for acl_side, acl_obj, direction, peer in (
            ("destination", dst_acl, "egress", src_ip),
            ("source", src_acl, "ingress", dst_ip)):
        if not acl_obj:
            continue
        ok, rule = _nacl_allows(acl_obj, peer, 44301, "tcp", dst_groups, direction)
        if not ok:
            return deny("network_acl", acl_obj.id,
                        f"return traffic on the ephemeral range is blocked "
                        f"({acl_side} {direction} has no rule for 1024-65535)")
    hops.append(_hop(len(hops) + 1, "return_path", "ephemeral 1024-65535", "allow",
                     "both ACLs permit the return traffic window"))

    return {"verdict": "allow", "blocked_by": None, "hops": hops}


def find_blocking_rule(topology: Topology, src_ip: str, dst_ip: str,
                       port: int = 443, protocol: str = "tcp") -> dict:
    result = explain(topology, src_ip, dst_ip, port, protocol)
    if result["verdict"] == "allow":
        return {"allowed": True, "blocked_by": None,
                "summary": f"{protocol}/{port} from {src_ip} to {dst_ip} is allowed"}
    blocked = result["blocked_by"]
    return {"allowed": False, "blocked_by": blocked,
            "summary": f"blocked by {blocked['layer']} {blocked['id']}: {blocked['detail']}"}


def list_reachable_peers(topology: Topology, src_ip: str, port: int = 443,
                         protocol: str = "tcp") -> list[dict]:
    out = []
    for eni in topology.enis:
        if eni.private_ip == src_ip:
            continue
        result = explain(topology, src_ip, eni.private_ip, port, protocol)
        out.append({"peer": eni.id, "ip": eni.private_ip,
                    "vpc": eni.vpc,
                    "reachable": result["verdict"] == "allow",
                    "blocked_by": (result["blocked_by"] or {}).get("id")})
    return out
