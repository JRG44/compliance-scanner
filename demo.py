"""Try the scanner without an AWS account.

moto pretends to be AWS in memory, so this never connects to anything real. It builds a small
account with some mistakes in it, scans it, fixes a few of them and scans again.

    pip install -r requirements-dev.txt
    python demo.py
"""

import json
import os
from pathlib import Path

import boto3
from moto import mock_aws

from scanner.cli import print_summary, scan

REGION = "us-east-2"
BUCKET = "demo-customer-files"


def build_account(session):
    iam = session.client("iam")
    iam.create_user(UserName="demo-admin")
    iam.create_login_profile(UserName="demo-admin", Password="Not-a-real-password-1")
    iam.create_access_key(UserName="demo-admin")
    policy = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    arn = iam.create_policy(PolicyName="demo-everything", PolicyDocument=json.dumps(policy))["Policy"]["Arn"]
    iam.attach_user_policy(UserName="demo-admin", PolicyArn=arn)

    s3 = session.client("s3")
    s3.create_bucket(Bucket=BUCKET, CreateBucketConfiguration={"LocationConstraint": REGION})
    s3.put_bucket_tagging(Bucket=BUCKET, Tagging={"TagSet": [{"Key": "data-class", "Value": "confidential"}]})

    # a security group with SSH open to everyone, attached to a public IP
    ec2 = session.client("ec2")
    subnet = ec2.describe_subnets()["Subnets"][0]
    group = ec2.create_security_group(GroupName="demo-web", Description="demo", VpcId=subnet["VpcId"])["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=open_ssh())
    interface = ec2.create_network_interface(SubnetId=subnet["SubnetId"], Groups=[group])["NetworkInterface"]
    address = ec2.allocate_address(Domain="vpc")
    ec2.associate_address(AllocationId=address["AllocationId"], NetworkInterfaceId=interface["NetworkInterfaceId"])
    return group


def open_ssh():
    return [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]


def fix_some_things(session, group):
    session.client("ec2").revoke_security_group_ingress(GroupId=group, IpPermissions=open_ssh())
    session.client("ec2").enable_ebs_encryption_by_default()
    session.client("iam").update_account_password_policy(MinimumPasswordLength=14)
    deny_http = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:*",
            "Resource": [f"arn:aws:s3:::{BUCKET}", f"arn:aws:s3:::{BUCKET}/*"],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        }],
    }
    session.client("s3").put_bucket_policy(Bucket=BUCKET, Policy=json.dumps(deny_http))


def main(out="output/demo"):
    # fake keys, so this can not use a real AWS login by accident
    for name in ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"]:
        os.environ[name] = "testing"
    os.environ.pop("AWS_PROFILE", None)

    # start fresh, so an older demo run does not mix with this one
    Path(out, "history.db").unlink(missing_ok=True)

    options = {"decisions_path": "risk_decisions.example.yaml", "redact": True, "simulated": True}
    with mock_aws():
        session = boto3.Session(region_name=REGION)
        group = build_account(session)

        print("=== First scan ===")
        first = scan(session, REGION, out, **options)
        print_summary(*first)

        print("\n=== Second scan, after fixing four things ===")
        fix_some_things(session, group)
        second = scan(session, REGION, out, **options)
        print_summary(*second)
    return first, second


if __name__ == "__main__":
    main()
