"""Read a live account into a Topology.

Only Describe* calls are made. The IAM policy in policies/read-only-demo.json is
the same set of actions, so an operator can attach it, review it in one screen,
and know the tool cannot change anything.

boto3 is an optional dependency: the engine, the evals and the demo all run
without it.
"""

from __future__ import annotations

from .model import (Eni, NetworkAcl, Peering, PortRange, Route, RouteTable,
                    Rule, SecurityGroup, Subnet, Topology, Vpc)


def _ports(permission: dict) -> list[PortRange]:
    protocol = str(permission.get("IpProtocol", "-1"))
    if protocol == "-1":
        return [PortRange(protocol="all")]
    if protocol in ("tcp", "udp"):
        return [PortRange(protocol=protocol,
                          from_port=int(permission.get("FromPort", 0)),
                          to_port=int(permission.get("ToPort", 65535)))]
    return [PortRange(protocol="all")]


def _sg_rules(permissions, direction: str) -> list[Rule]:
    rules: list[Rule] = []
    for perm in permissions:
        windows = _ports(perm)
        for window in windows:
            for rng in perm.get("IpRanges", []):
                rules.append(Rule(cidr=rng.get("CidrIp", ""), ports=window,
                                  description=rng.get("Description", "")))
            for group in perm.get("UserIdGroupPairs", []):
                rules.append(Rule(peer_group=group.get("GroupId", ""), ports=window))
    return rules


def _acl_rules(entries, egress: bool) -> list[Rule]:
    rules = []
    for entry in entries:
        if bool(entry.get("Egress")) != egress:
            continue
        protocol = str(entry.get("Protocol", "-1"))
        window = (PortRange(protocol="all") if protocol == "-1"
                  else PortRange(protocol={"6": "tcp", "17": "udp"}.get(protocol, protocol),
                                 from_port=int(entry.get("PortRange", {}).get("From", 0)),
                                 to_port=int(entry.get("PortRange", {}).get("To", 65535))))
        rules.append(Rule(cidr=entry.get("CidrBlock", ""), ports=window,
                          action="allow" if entry.get("RuleAction") == "allow" else "deny",
                          rule_number=int(entry.get("RuleNumber", 0))))
    return rules


def collect(profile: str | None = None, region: str | None = None) -> Topology:
    try:
        import boto3
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise RuntimeError(
            "boto3 is not installed; pip install 'vpc-path[aws]' or use a saved topology"
        ) from exc

    session = boto3.Session(profile_name=profile, region_name=region)
    ec2 = session.client("ec2")
    topology = Topology(name=f"aws:{session.region_name or 'default'}")

    for vpc in ec2.describe_vpcs()["Vpcs"]:
        topology.vpcs.append(Vpc(id=vpc["VpcId"], cidr=vpc["CidrBlock"]))

    subnets = ec2.describe_subnets()["Subnets"]
    route_tables = ec2.describe_route_tables()["RouteTables"]
    ac_ls = ec2.describe_network_acls()["NetworkAcls"]

    subnet_rtb, subnet_acl = {}, {}
    for table in route_tables:
        for assoc in table.get("Associations", []):
            if assoc.get("SubnetId"):
                subnet_rtb[assoc["SubnetId"]] = table["RouteTableId"]
        topology.route_tables.append(RouteTable(
            id=table["RouteTableId"],
            routes=[Route(destination=r.get("DestinationCidrBlock", ""),
                          target=(r.get("GatewayId") or r.get("NatGatewayId")
                                  or r.get("VpcPeeringConnectionId") or r.get("TransitGatewayId")
                                  or r.get("NetworkInterfaceId") or "local"))
                    for r in table.get("Routes", [])]))
    for acl in ac_ls:
        for assoc in acl.get("Associations", []):
            if assoc.get("SubnetId"):
                subnet_acl[assoc["SubnetId"]] = acl["NetworkAclId"]
        entries = acl.get("Entries", [])
        topology.network_acls.append(NetworkAcl(
            id=acl["NetworkAclId"], ingress=_acl_rules(entries, egress=False),
            egress=_acl_rules(entries, egress=True)))

    for subnet in subnets:
        vpc = next((v for v in topology.vpcs if v.id == subnet["VpcId"]), None)
        if not vpc:
            continue
        vpc.subnets.append(Subnet(
            id=subnet["SubnetId"], cidr=subnet["CidrBlock"],
            route_table=subnet_rtb.get(subnet["SubnetId"], ""),
            nacl=subnet_acl.get(subnet["SubnetId"], "")))

    for group in ec2.describe_security_groups()["SecurityGroups"]:
        topology.security_groups.append(SecurityGroup(
            id=group["GroupId"], name=group.get("GroupName", ""),
            ingress=_sg_rules(group.get("IpPermissions", []), "ingress"),
            egress=_sg_rules(group.get("IpPermissionsEgress", []), "egress")))

    for eni in ec2.describe_network_interfaces()["NetworkInterfaces"]:
        address = eni.get("PrivateIpAddress")
        if not address:
            continue
        topology.enis.append(Eni(
            id=eni["NetworkInterfaceId"], vpc=eni["VpcId"], subnet=eni["SubnetId"],
            private_ip=address,
            security_groups=[g["GroupId"] for g in eni.get("Groups", [])]))

    for peer in ec2.describe_vpc_peering_connections()["VpcPeeringConnections"]:
        topology.peerings.append(Peering(
            id=peer["VpcPeeringConnectionId"],
            vpc_a=peer["RequesterVpcInfo"]["VpcId"],
            vpc_b=peer["AccepterVpcInfo"]["VpcId"]))

    topology.internet_gateways = [g["InternetGatewayId"]
                                  for g in ec2.describe_internet_gateways()["InternetGateways"]]
    return topology
