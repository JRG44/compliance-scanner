"""CIS section 2: Storage (S3)."""

import json
from fnmatch import fnmatchcase

from botocore.exceptions import ClientError

from scanner.checks.iam import as_list
from scanner.models import ERROR, FAIL, NA, PASS

BLOCK_SETTINGS = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]


def check_block_public_access(ctx):
    check_id = "s3-block-public-access"
    try:
        response = ctx.client("s3control").get_public_access_block(AccountId=ctx.account_id)
        settings = response["PublicAccessBlockConfiguration"]
    except ClientError as error:
        if error.response["Error"]["Code"] != "NoSuchPublicAccessBlockConfiguration":
            raise
        settings = {}    # never set up, so all four are off

    evidence = [ctx.save_evidence("s3:GetAccountPublicAccessBlock", settings)]
    turned_off = [name for name in BLOCK_SETTINGS if not settings.get(name)]
    if turned_off:
        status, detail = FAIL, "Account level settings turned off: " + ", ".join(turned_off)
    else:
        status, detail = PASS, "All four account level Block Public Access settings are on"
    return [ctx.finding(check_id, status, ctx.account_name, detail, evidence)]


def is_http_only(condition):
    """True if the condition is aws:SecureTransport = false and nothing else.

    Any extra condition would narrow the deny, so some HTTP requests could still get in.
    """
    if len(condition) != 1:
        return False
    operator, tests = list(condition.items())[0]
    if operator not in ("Bool", "BoolIfExists") or len(tests) != 1:
        return False
    key, value = list(tests.items())[0]
    return key.lower() == "aws:securetransport" and [str(v).lower() for v in as_list(value)] == ["false"]


def denies_http(policy, bucket_arn):
    """True if the policy blocks all plain HTTP requests to the bucket and its objects."""
    covers_bucket = covers_objects = False
    for statement in as_list(policy.get("Statement", [])):
        everyone = statement.get("Principal") in ("*", {"AWS": "*"}, {"AWS": ["*"]})
        all_actions = any(action.lower() in ("*", "s3:*") for action in as_list(statement.get("Action", [])))

        http_only = is_http_only(statement.get("Condition", {}))
        if statement.get("Effect") != "Deny" or not (everyone and all_actions and http_only):
            continue

        for resource in as_list(statement.get("Resource", [])):
            covers_bucket = covers_bucket or fnmatchcase(bucket_arn, resource)
            covers_objects = covers_objects or fnmatchcase(bucket_arn + "/any-object", resource)
    return covers_bucket and covers_objects


def is_confidential(tags):
    return any(t["Key"] == "data-class" and t["Value"].lower() == "confidential" for t in tags)


def get_bucket_tags(s3, bucket):
    try:
        return s3.get_bucket_tagging(Bucket=bucket)["TagSet"]
    except ClientError as error:
        if error.response["Error"]["Code"] == "NoSuchTagSet":
            return []
        raise


def check_bucket_tls(ctx):
    check_id = "s3-require-tls"
    s3 = ctx.client("s3")
    buckets = s3.list_buckets()["Buckets"]
    findings = []
    for bucket in buckets:
        name = bucket["Name"]
        arn = f"arn:aws:s3:::{name}"
        try:
            tags = get_bucket_tags(s3, name)
            try:
                policy = json.loads(s3.get_bucket_policy(Bucket=name)["Policy"])
            except ClientError as error:
                if error.response["Error"]["Code"] != "NoSuchBucketPolicy":
                    raise
                policy = {}
        except ClientError as error:
            # one locked bucket should not stop the rest from being checked
            code = error.response["Error"]["Code"]
            findings.append(ctx.finding(check_id, ERROR, arn, f"Could not read the bucket settings ({code})"))
            continue

        evidence = [ctx.save_evidence("s3:GetBucketPolicy", {"Bucket": name, "Policy": policy, "Tags": tags})]
        if denies_http(policy, arn):
            status, detail = PASS, "Bucket policy denies requests that do not use TLS"
        else:
            status, detail = FAIL, "Bucket policy does not deny plain HTTP requests"
        findings.append(ctx.finding(check_id, status, arn, detail, evidence, confidential=is_confidential(tags)))

    if not findings:
        evidence = [ctx.save_evidence("s3:ListAllMyBuckets", {"Buckets": []})]
        findings.append(ctx.finding(check_id, NA, ctx.account_name, "There are no S3 buckets", evidence))
    return findings
