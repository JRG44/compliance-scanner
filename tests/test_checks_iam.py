import json
from datetime import timedelta

from conftest import statuses

from scanner.checks import iam


class FakeSummary:
    """moto always says root has no MFA, so these tests swap in their own account summary."""

    def __init__(self, **values):
        self.values = values

    def get_account_summary(self):
        return {"SummaryMap": self.values}


def use_summary(ctx, monkeypatch, **values):
    monkeypatch.setattr(ctx, "client", lambda service, region=None: FakeSummary(**values))


def add_user(ctx, name="joey", password=True):
    client = ctx.client("iam")
    client.create_user(UserName=name)
    if password:
        client.create_login_profile(UserName=name, Password="Not-a-real-password-1")
    return client


# root user

def test_root_mfa_pass(ctx, monkeypatch):
    use_summary(ctx, monkeypatch, AccountMFAEnabled=1)
    assert statuses(iam.check_root_mfa(ctx)) == ["PASS"]


def test_root_mfa_fail(ctx):
    assert statuses(iam.check_root_mfa(ctx)) == ["FAIL"]


def test_root_mfa_pass_when_root_can_not_sign_in(ctx, monkeypatch):
    use_summary(ctx, monkeypatch, AccountMFAEnabled=0, AccountPasswordPresent=0, AccountAccessKeysPresent=0)
    assert statuses(iam.check_root_mfa(ctx)) == ["PASS"]


def test_root_access_keys_pass(ctx, monkeypatch):
    use_summary(ctx, monkeypatch, AccountAccessKeysPresent=0)
    assert statuses(iam.check_root_access_keys(ctx)) == ["PASS"]


def test_root_access_keys_fail(ctx, monkeypatch):
    use_summary(ctx, monkeypatch, AccountAccessKeysPresent=1)
    assert statuses(iam.check_root_access_keys(ctx)) == ["FAIL"]


# password policy

def test_password_policy_fail_when_missing(ctx):
    assert statuses(iam.check_password_policy(ctx)) == ["FAIL"]


def test_password_policy_edges(ctx):
    client = ctx.client("iam")
    client.update_account_password_policy(MinimumPasswordLength=13)
    assert statuses(iam.check_password_policy(ctx)) == ["FAIL"]
    client.update_account_password_policy(MinimumPasswordLength=14)
    assert statuses(iam.check_password_policy(ctx)) == ["PASS"]


# user MFA

def test_user_mfa_fail(ctx):
    add_user(ctx)
    assert statuses(iam.check_user_mfa(ctx)) == ["FAIL"]


def test_user_mfa_pass(ctx):
    client = add_user(ctx)
    client.enable_mfa_device(
        UserName="joey", SerialNumber="arn:aws:iam::123456789012:mfa/joey",
        AuthenticationCode1="123456", AuthenticationCode2="654321",
    )
    assert statuses(iam.check_user_mfa(ctx)) == ["PASS"]


def test_user_mfa_skips_users_without_a_password(ctx):
    add_user(ctx, "robot", password=False)
    assert statuses(iam.check_user_mfa(ctx)) == ["N/A"]


# key rotation, the clock is moved forward because moto keys are always brand new

def test_key_rotation_edges(ctx):
    client = add_user(ctx)
    client.create_access_key(UserName="joey")
    start = ctx.now

    ctx.now = start + timedelta(days=90, hours=1)
    assert statuses(iam.check_key_rotation(ctx)) == ["PASS"]
    ctx.now = start + timedelta(days=91, hours=1)
    assert statuses(iam.check_key_rotation(ctx)) == ["FAIL"]


def test_key_rotation_ignores_inactive_keys(ctx):
    client = add_user(ctx)
    key = client.create_access_key(UserName="joey")["AccessKey"]
    client.update_access_key(UserName="joey", AccessKeyId=key["AccessKeyId"], Status="Inactive")
    ctx.now += timedelta(days=400)
    assert statuses(iam.check_key_rotation(ctx)) == ["N/A"]


# unused credentials

def test_unused_credentials_edges(ctx):
    client = add_user(ctx)
    client.create_access_key(UserName="joey")
    start = ctx.now

    ctx.now = start + timedelta(days=44, hours=1)
    assert statuses(iam.check_unused_credentials(ctx)) == ["PASS", "PASS"]
    ctx.now = start + timedelta(days=45, hours=1)
    assert statuses(iam.check_unused_credentials(ctx)) == ["FAIL", "FAIL"]


def test_unused_credentials_without_users(ctx):
    assert statuses(iam.check_unused_credentials(ctx)) == ["N/A"]


def test_full_key_id_is_never_shown(ctx):
    client = add_user(ctx)
    key_id = client.create_access_key(UserName="joey")["AccessKey"]["AccessKeyId"]
    findings = iam.check_key_rotation(ctx)
    evidence = "".join(p.read_text() for p in ctx.evidence.folder.iterdir())
    assert key_id not in findings[0].detail
    assert key_id not in evidence


# admin policies

def attach_policy(ctx, statement):
    client = add_user(ctx, password=False)
    document = json.dumps({"Version": "2012-10-17", "Statement": statement})
    arn = client.create_policy(PolicyName="custom", PolicyDocument=document)["Policy"]["Arn"]
    client.attach_user_policy(UserName="joey", PolicyArn=arn)


def test_admin_policy_fail(ctx):
    attach_policy(ctx, [{"Effect": "Allow", "Action": "*", "Resource": "*"}])
    assert statuses(iam.check_admin_policies(ctx)) == ["FAIL"]


def test_admin_policy_pass(ctx):
    attach_policy(ctx, [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}])
    assert statuses(iam.check_admin_policies(ctx)) == ["PASS"]


def test_admin_policy_handles_single_statements_and_lists():
    assert iam.allows_full_admin({"Statement": {"Effect": "Allow", "Action": ["ec2:*", "*"], "Resource": ["*"]}})
    assert not iam.allows_full_admin({"Statement": {"Effect": "Deny", "Action": "*", "Resource": "*"}})


def test_admin_policy_without_policies(ctx):
    assert statuses(iam.check_admin_policies(ctx)) == ["N/A"]
