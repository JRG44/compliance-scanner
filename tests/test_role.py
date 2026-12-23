from pathlib import Path

import boto3
import yaml
from test_checks_iam import attach_policy
from test_checks_monitoring import build_alarm
from test_checks_storage import make_bucket

from scanner.runner import run_checks

ROLE_FILE = Path(__file__).parent.parent / "iam" / "scanner-role.yaml"

# AWS uses a different permission name than the API call for these
RENAMED = {
    "s3:ListBuckets": "s3:ListAllMyBuckets",
    "s3-control:GetPublicAccessBlock": "s3:GetAccountPublicAccessBlock",
    "cloudwatch-logs:DescribeMetricFilters": "logs:DescribeMetricFilters",
    "config-service:DescribeConfigurationRecorders": "config:DescribeConfigurationRecorders",
    "config-service:DescribeConfigurationRecorderStatus": "config:DescribeConfigurationRecorderStatus",
}


def role_actions():
    template = yaml.safe_load(ROLE_FILE.read_text(encoding="utf-8"))
    policy = template["Resources"]["ScannerRole"]["Properties"]["Policies"][0]["PolicyDocument"]
    assert [s["Effect"] for s in policy["Statement"]] == ["Allow"]
    return policy["Statement"][0]["Action"]


def test_role_can_only_read():
    for action in role_actions():
        name = action.split(":")[1]
        assert name.startswith(("Get", "List", "Describe")), f"{action} is not a read action"
        assert "*" not in action


def test_role_matches_the_calls_the_scanner_makes(ctx):
    """Write down every AWS call made during a full scan and compare it with the role."""
    make_bucket(ctx)
    attach_policy(ctx, [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}])
    ctx.client("iam").create_access_key(UserName="joey")
    build_alarm(ctx)

    calls = set()

    def write_down(event_name, **kwargs):
        # looks like before-call.iam.ListUsers
        _, service, operation = event_name.split(".")
        action = f"{service}:{operation}"
        calls.add(RENAMED.get(action, action))

    ctx.session = boto3.Session(region_name=ctx.region)
    ctx.session.events.register("before-call.*.*", write_down)
    findings = run_checks(ctx)

    assert "ERROR" not in {f.status for f in findings}
    assert calls == set(role_actions())
