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


# root user

def test_root_mfa_pass(ctx, monkeypatch):
    use_summary(ctx, monkeypatch, AccountMFAEnabled=1)
    assert statuses(iam.check_root_mfa(ctx)) == ["PASS"]


def test_root_mfa_fail(ctx):
    assert statuses(iam.check_root_mfa(ctx)) == ["FAIL"]


def test_root_mfa_pass_when_root_can_not_sign_in(ctx, monkeypatch):
    use_summary(ctx, monkeypatch, AccountMFAEnabled=0, AccountPasswordPresent=0, AccountAccessKeysPresent=0)
    assert statuses(iam.check_root_mfa(ctx)) == ["PASS"]
