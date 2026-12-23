from botocore.exceptions import BotoCoreError, ClientError

from scanner.checks import ALL_CHECKS
from scanner.models import ERROR


def run_checks(ctx, checks=ALL_CHECKS):
    """Run every check. If one can not run it becomes an ERROR, never a PASS."""
    findings = []
    for check_id, check in checks.items():
        try:
            findings += check(ctx)
        except ClientError as error:
            code = error.response["Error"]["Code"]
            detail = f"AWS refused {error.operation_name} ({code}), so this was not tested"
            findings.append(ctx.finding(check_id, ERROR, ctx.account_name, detail))
        except BotoCoreError as error:
            detail = f"Could not reach AWS ({type(error).__name__}), so this was not tested"
            findings.append(ctx.finding(check_id, ERROR, ctx.account_name, detail))
    return findings
