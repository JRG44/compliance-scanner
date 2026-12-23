"""CIS section 1: Identity and Access Management."""

from botocore.exceptions import ClientError

from scanner.models import FAIL, NA, PASS

MIN_PASSWORD_LENGTH = 14
MAX_KEY_AGE_DAYS = 90
MAX_UNUSED_DAYS = 45


def check_root_mfa(ctx):
    summary = ctx.client("iam").get_account_summary()["SummaryMap"]
    evidence = [ctx.save_evidence("iam:GetAccountSummary", summary)]

    if summary.get("AccountMFAEnabled") == 1:
        status, detail = PASS, "Root user has MFA enabled"
    elif summary.get("AccountPasswordPresent") == 0 and summary.get("AccountAccessKeysPresent") == 0:
        # accounts inside an AWS Organization can have the root login removed completely
        status, detail = PASS, "Root user has no password or access keys, so nobody can sign in as root"
    else:
        status, detail = FAIL, "Root user does not have MFA enabled"
    return [ctx.finding("iam-root-mfa", status, ctx.root_arn, detail, evidence)]


def check_root_access_keys(ctx):
    summary = ctx.client("iam").get_account_summary()["SummaryMap"]
    evidence = [ctx.save_evidence("iam:GetAccountSummary", summary)]

    if summary.get("AccountAccessKeysPresent", 0) == 0:
        status, detail = PASS, "Root user has no access keys"
    else:
        status, detail = FAIL, "Root user has an active access key"
    return [ctx.finding("iam-root-access-keys", status, ctx.root_arn, detail, evidence)]


def check_password_policy(ctx):
    check_id = "iam-password-length"
    try:
        policy = ctx.client("iam").get_account_password_policy()["PasswordPolicy"]
    except ClientError as error:
        if error.response["Error"]["Code"] != "NoSuchEntity":
            raise
        evidence = [ctx.save_evidence("iam:GetAccountPasswordPolicy", {"PasswordPolicy": None})]
        detail = "No password policy is set, so the AWS default of 8 characters applies"
        return [ctx.finding(check_id, FAIL, ctx.account_name, detail, evidence)]

    evidence = [ctx.save_evidence("iam:GetAccountPasswordPolicy", policy)]
    length = policy.get("MinimumPasswordLength", 0)
    status = PASS if length >= MIN_PASSWORD_LENGTH else FAIL
    detail = f"Minimum password length is {length}, CIS asks for {MIN_PASSWORD_LENGTH}"
    return [ctx.finding(check_id, status, ctx.account_name, detail, evidence)]


def get_users(ctx):
    """Collect every IAM user with their password, MFA and key info.

    Three checks use this, so the answer is kept in ctx.cache and AWS is only asked once.
    """
    if "users" in ctx.cache:
        return ctx.cache["users"]

    iam = ctx.client("iam")
    users = []
    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            name = user["UserName"]
            try:
                profile = iam.get_login_profile(UserName=name)["LoginProfile"]
                password_created = profile["CreateDate"]
            except ClientError as error:
                if error.response["Error"]["Code"] != "NoSuchEntity":
                    raise
                password_created = None    # no console password

            keys = []
            for key in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
                last_used = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])
                keys.append({
                    "last4": key["AccessKeyId"][-4:],
                    "status": key["Status"],
                    "created": key["CreateDate"],
                    "last_used": last_used["AccessKeyLastUsed"].get("LastUsedDate"),
                })

            users.append({
                "arn": user["Arn"],
                "password_created": password_created,
                "password_last_used": user.get("PasswordLastUsed"),
                "mfa_devices": len(iam.list_mfa_devices(UserName=name)["MFADevices"]),
                "access_keys": keys,
            })

    # this file combines several calls, and only keeps the last 4 characters of each key ID
    evidence = [ctx.save_evidence("iam:ListUsers", {
        "CombinedFrom": ["ListUsers", "GetLoginProfile", "ListMFADevices", "ListAccessKeys", "GetAccessKeyLastUsed"],
        "Users": users,
    })]
    ctx.cache["users"] = (users, evidence)
    return users, evidence


def check_user_mfa(ctx):
    check_id = "iam-user-mfa"
    users, evidence = get_users(ctx)
    findings = []
    for user in users:
        if user["password_created"] is None:
            continue    # can not sign in to the console, so MFA does not apply
        if user["mfa_devices"] > 0:
            status, detail = PASS, "Console user has MFA"
        else:
            status, detail = FAIL, "Console user does not have MFA"
        findings.append(ctx.finding(check_id, status, user["arn"], detail, evidence))

    if not findings:
        findings.append(ctx.finding(check_id, NA, ctx.account_name, "No IAM users have a console password", evidence))
    return findings


def check_key_rotation(ctx):
    check_id = "iam-key-rotation"
    users, evidence = get_users(ctx)
    findings = []
    for user in users:
        for key in user["access_keys"]:
            if key["status"] != "Active":
                continue
            age = (ctx.now - key["created"]).days
            status = FAIL if age > MAX_KEY_AGE_DAYS else PASS
            detail = f"Access key ending in {key['last4']} is {age} days old, the limit is {MAX_KEY_AGE_DAYS}"
            findings.append(ctx.finding(check_id, status, user["arn"], detail, evidence))

    if not findings:
        findings.append(ctx.finding(check_id, NA, ctx.account_name, "No IAM users have active access keys", evidence))
    return findings


def check_unused_credentials(ctx):
    check_id = "iam-unused-credentials"
    users, evidence = get_users(ctx)
    findings = []
    for user in users:
        # (name, last time it was used). If it was never used, count from when it was created.
        credentials = []
        if user["password_created"]:
            credentials.append(("Password", user["password_last_used"] or user["password_created"]))
        for key in user["access_keys"]:
            if key["status"] == "Active":
                credentials.append((f"Access key ending in {key['last4']}", key["last_used"] or key["created"]))

        for name, last_used in credentials:
            days = (ctx.now - last_used).days
            status = FAIL if days >= MAX_UNUSED_DAYS else PASS
            detail = f"{name} has been idle for {days} days, the limit is {MAX_UNUSED_DAYS}"
            findings.append(ctx.finding(check_id, status, user["arn"], detail, evidence))

    if not findings:
        detail = "No IAM users have a password or active key"
        findings.append(ctx.finding(check_id, NA, ctx.account_name, detail, evidence))
    return findings


def as_list(value):
    """IAM policies allow one item or a list of items, so always turn it into a list."""
    return value if isinstance(value, list) else [value]


def allows_full_admin(document):
    for statement in as_list(document.get("Statement", [])):
        if (
            statement.get("Effect") == "Allow"
            and any(action in ("*", "*:*") for action in as_list(statement.get("Action", [])))
            and "*" in as_list(statement.get("Resource", []))
        ):
            return True
    return False


def check_admin_policies(ctx):
    """Looks at customer managed policies that are attached to something.

    AWS managed policies like AdministratorAccess are skipped, the same way Security Hub IAM.1 does it.
    """
    check_id = "iam-no-full-admin"
    iam = ctx.client("iam")
    findings = []
    for page in iam.get_paginator("list_policies").paginate(Scope="Local", OnlyAttached=True):
        for policy in page["Policies"]:
            version = iam.get_policy_version(PolicyArn=policy["Arn"], VersionId=policy["DefaultVersionId"])
            document = version["PolicyVersion"]["Document"]
            evidence = [ctx.save_evidence("iam:GetPolicyVersion", {"Arn": policy["Arn"], "Document": document})]
            if allows_full_admin(document):
                status, detail = FAIL, "Attached policy allows every action on every resource"
            else:
                status, detail = PASS, "Attached policy does not allow full admin"
            findings.append(ctx.finding(check_id, status, policy["Arn"], detail, evidence))

    if not findings:
        evidence = [ctx.save_evidence("iam:ListPolicies", {"Policies": []})]
        detail = "No customer managed policies are attached"
        findings.append(ctx.finding(check_id, NA, ctx.account_name, detail, evidence))
    return findings
