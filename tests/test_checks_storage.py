import json

import pytest
from botocore.exceptions import ClientError
from conftest import REGION, statuses

from scanner.checks import storage

BUCKET = "test-bucket"
ARN = f"arn:aws:s3:::{BUCKET}"


def tls_statement(**changes):
    statement = {
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:*",
        "Resource": [ARN, ARN + "/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }
    statement.update(changes)
    return statement


def make_bucket(ctx, statement=None):
    s3 = ctx.client("s3")
    s3.create_bucket(Bucket=BUCKET, CreateBucketConfiguration={"LocationConstraint": REGION})
    if statement:
        s3.put_bucket_policy(Bucket=BUCKET, Policy=json.dumps({"Version": "2012-10-17", "Statement": [statement]}))
    return s3


def set_public_access_block(ctx, **changes):
    settings = {name: True for name in storage.BLOCK_SETTINGS}
    settings.update(changes)
    ctx.client("s3control").put_public_access_block(
        AccountId=ctx.account_id, PublicAccessBlockConfiguration=settings
    )


def test_block_public_access_pass(ctx):
    set_public_access_block(ctx)
    assert statuses(storage.check_block_public_access(ctx)) == ["PASS"]


def test_block_public_access_fail_when_never_set(ctx):
    assert statuses(storage.check_block_public_access(ctx)) == ["FAIL"]


def test_block_public_access_fail_when_one_is_off(ctx):
    set_public_access_block(ctx, BlockPublicPolicy=False)
    findings = storage.check_block_public_access(ctx)
    assert statuses(findings) == ["FAIL"]
    assert findings[0].detail.endswith("BlockPublicPolicy")


def test_bucket_tls_pass(ctx):
    make_bucket(ctx, tls_statement())
    assert statuses(storage.check_bucket_tls(ctx)) == ["PASS"]


def test_bucket_tls_fail_without_policy(ctx):
    make_bucket(ctx)
    assert statuses(storage.check_bucket_tls(ctx)) == ["FAIL"]


def test_bucket_tls_without_buckets(ctx):
    assert statuses(storage.check_bucket_tls(ctx)) == ["N/A"]


# policies that look right at first but still let some HTTP requests through
@pytest.mark.parametrize("changes", [
    {"Effect": "Allow"},
    {"Principal": {"AWS": "arn:aws:iam::123456789012:user/joey"}},
    {"Action": "s3:GetObject"},
    {"Resource": ARN + "/*"},
    {"Resource": ARN},
    {"Condition": {"Bool": {"aws:SecureTransport": "true"}}},
    {"Condition": {"Bool": {"aws:SecureTransport": "false"}, "StringEquals": {"aws:PrincipalOrgID": "o-1"}}},
    {"Condition": {}},
])
def test_weak_tls_policies_are_not_accepted(changes):
    assert not storage.denies_http({"Statement": [tls_statement(**changes)]}, ARN)


@pytest.mark.parametrize("changes", [
    {"Principal": {"AWS": "*"}},
    {"Resource": "*"},
    {"Resource": ARN + "*"},
    {"Condition": {"Bool": {"aws:securetransport": ["false"]}}},
])
def test_other_ways_to_write_the_same_policy(changes):
    assert storage.denies_http({"Statement": tls_statement(**changes)}, ARN)


def test_confidential_tag(ctx):
    s3 = make_bucket(ctx)
    s3.put_bucket_tagging(Bucket=BUCKET, Tagging={"TagSet": [{"Key": "data-class", "Value": "Confidential"}]})
    assert storage.check_bucket_tls(ctx)[0].confidential


def test_locked_bucket_is_an_error_not_a_pass(ctx, monkeypatch):
    make_bucket(ctx, tls_statement())

    def denied(s3, bucket):
        raise ClientError({"Error": {"Code": "AccessDenied"}}, "GetBucketTagging")

    monkeypatch.setattr(storage, "get_bucket_tags", denied)
    assert statuses(storage.check_bucket_tls(ctx)) == ["ERROR"]
