"""CIS section 1: Identity and Access Management."""

from scanner.models import FAIL, PASS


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
