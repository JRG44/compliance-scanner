"""CIS section 5: Networking and EC2."""

from scanner.checks.storage import is_confidential
from scanner.models import FAIL, NA, PASS

ADMIN_PORTS = {22: "SSH", 3389: "RDP"}


def check_ebs_encryption(ctx):
    response = ctx.client("ec2").get_ebs_encryption_by_default()
    evidence = [ctx.save_evidence("ec2:GetEbsEncryptionByDefault", response)]
    if response["EbsEncryptionByDefault"]:
        status, detail = PASS, "New EBS volumes in this region are encrypted by default"
    else:
        status, detail = FAIL, "New EBS volumes in this region are not encrypted by default"
    return [ctx.finding("ec2-ebs-encryption", status, ctx.account_name, detail, evidence)]


def open_admin_ports(group):
    """Return the admin ports this security group opens to the whole internet."""
    found = set()
    for rule in group["IpPermissions"]:
        open_to_world = (
            any(r["CidrIp"] == "0.0.0.0/0" for r in rule.get("IpRanges", []))
            or any(r["CidrIpv6"] == "::/0" for r in rule.get("Ipv6Ranges", []))
        )
        if not open_to_world:
            continue
        for port in ADMIN_PORTS:
            everything = rule["IpProtocol"] == "-1"    # -1 means every protocol and every port
            if everything or (rule["IpProtocol"] in ("tcp", "udp") and rule["FromPort"] <= port <= rule["ToPort"]):
                found.add(port)
    return sorted(found)


def groups_on_public_ips(interfaces):
    """Security group IDs that are attached to something with a public IP address."""
    group_ids = set()
    for interface in interfaces:
        if interface.get("Association", {}).get("PublicIp"):
            group_ids.update(g["GroupId"] for g in interface["Groups"])
    return group_ids


def check_open_admin_ports(ctx):
    check_id = "ec2-open-admin-ports"
    ec2 = ctx.client("ec2")
    groups = []
    for page in ec2.get_paginator("describe_security_groups").paginate():
        groups += page["SecurityGroups"]
    interfaces = []
    for page in ec2.get_paginator("describe_network_interfaces").paginate():
        interfaces += page["NetworkInterfaces"]

    evidence = [
        ctx.save_evidence("ec2:DescribeSecurityGroups", {"SecurityGroups": groups}),
        ctx.save_evidence("ec2:DescribeNetworkInterfaces", {"NetworkInterfaces": interfaces}),
    ]
    public_groups = groups_on_public_ips(interfaces)

    findings = []
    for group in groups:
        arn = f"arn:aws:ec2:{ctx.region}:{ctx.account_id}:security-group/{group['GroupId']}"
        ports = open_admin_ports(group)
        exposed = group["GroupId"] in public_groups
        if ports:
            names = " and ".join(f"{ADMIN_PORTS[p]} ({p})" for p in ports)
            detail = f"{names} open to the whole internet"
            detail += ", and it is attached to a public IP" if exposed else ", but it is not attached to a public IP"
            status = FAIL
        else:
            status, detail = PASS, "SSH and RDP are not open to the whole internet"
        findings.append(ctx.finding(
            check_id, status, arn, detail, evidence,
            internet_facing=exposed, confidential=is_confidential(group.get("Tags", [])),
        ))

    if not findings:
        findings.append(ctx.finding(check_id, NA, ctx.account_name, "There are no security groups", evidence))
    return findings
