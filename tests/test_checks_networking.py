import pytest
from conftest import statuses

from scanner.checks import networking


def test_ebs_encryption(ctx):
    assert statuses(networking.check_ebs_encryption(ctx)) == ["FAIL"]
    ctx.client("ec2").enable_ebs_encryption_by_default()
    assert statuses(networking.check_ebs_encryption(ctx)) == ["PASS"]


def add_group(ctx, port=22, cidr="0.0.0.0/0", tags=()):
    ec2 = ctx.client("ec2")
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    group_id = ec2.create_security_group(GroupName="web", Description="test", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": cidr}]},
    ])
    if tags:
        ec2.create_tags(Resources=[group_id], Tags=list(tags))
    return ec2, group_id


def result_for(ctx, group_id):
    return next(f for f in networking.check_open_admin_ports(ctx) if f.resource.endswith(group_id))


@pytest.mark.parametrize("port, cidr, expected", [
    (22, "0.0.0.0/0", "FAIL"),
    (3389, "0.0.0.0/0", "FAIL"),
    (443, "0.0.0.0/0", "PASS"),
    (22, "10.0.0.0/8", "PASS"),
])
def test_open_ports(ctx, port, cidr, expected):
    _, group_id = add_group(ctx, port, cidr)
    assert result_for(ctx, group_id).status == expected


def rule(protocol="tcp", start=22, end=22, v4=(), v6=()):
    found = {
        "IpProtocol": protocol,
        "IpRanges": [{"CidrIp": c} for c in v4],
        "Ipv6Ranges": [{"CidrIpv6": c} for c in v6],
    }
    if protocol != "-1":    # AWS leaves the ports out when every protocol is allowed
        found.update(FromPort=start, ToPort=end)
    return {"IpPermissions": [found]}


def test_open_ports_special_cases():
    assert networking.open_admin_ports(rule(v6=["::/0"])) == [22]
    assert networking.open_admin_ports(rule("-1", v4=["0.0.0.0/0"])) == [22, 3389]
    assert networking.open_admin_ports(rule(start=0, end=65535, v4=["0.0.0.0/0"])) == [22, 3389]
    assert networking.open_admin_ports(rule("icmp", -1, -1, v4=["0.0.0.0/0"])) == []


def test_internet_facing_and_confidential(ctx):
    ec2, group_id = add_group(ctx, tags=[{"Key": "data-class", "Value": "confidential"}])
    assert not result_for(ctx, group_id).internet_facing

    subnet = ec2.describe_subnets()["Subnets"][0]["SubnetId"]
    interface = ec2.create_network_interface(SubnetId=subnet, Groups=[group_id])["NetworkInterface"]
    address = ec2.allocate_address(Domain="vpc")
    ec2.associate_address(AllocationId=address["AllocationId"], NetworkInterfaceId=interface["NetworkInterfaceId"])

    finding = result_for(ctx, group_id)
    assert finding.internet_facing
    assert finding.confidential
