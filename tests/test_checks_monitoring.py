import pytest
from conftest import statuses
from test_checks_logs import make_trail

from scanner.checks import monitoring

ROOT_FILTER = (
    '{ $.userIdentity.type = "Root" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != "AwsServiceEvent" }'
)


def build_alarm(ctx, stop_after="subscription", pattern=ROOT_FILTER):
    """Build the alarm chain one link at a time, so a test can leave out the last links."""
    logs = ctx.client("logs")
    logs.create_log_group(logGroupName="trail")
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account_id}:log-group:trail:*"
    make_trail(ctx, CloudWatchLogsLogGroupArn=group_arn, CloudWatchLogsRoleArn="arn:aws:iam::123456789012:role/x")
    if stop_after == "trail":
        return
    logs.put_metric_filter(
        logGroupName="trail", filterName="root", filterPattern=pattern,
        metricTransformations=[{"metricName": "RootUse", "metricNamespace": "CIS", "metricValue": "1"}],
    )
    if stop_after == "filter":
        return
    sns = ctx.client("sns")
    topic = sns.create_topic(Name="alerts")["TopicArn"]
    ctx.client("cloudwatch").put_metric_alarm(
        AlarmName="root", MetricName="RootUse", Namespace="CIS", Statistic="Sum", Period=300, EvaluationPeriods=1,
        Threshold=1, ComparisonOperator="GreaterThanOrEqualToThreshold", AlarmActions=[topic],
    )
    if stop_after == "alarm":
        return
    sns.subscribe(TopicArn=topic, Protocol="email", Endpoint="person@example.com")


def test_root_alarm_pass(ctx):
    build_alarm(ctx)
    assert statuses(monitoring.check_root_alarm(ctx)) == ["PASS"]


@pytest.mark.parametrize("stop_after, message", [
    ("trail", "No metric filter"),
    ("filter", "no alarm uses it"),
    ("alarm", "does not notify anyone"),
])
def test_root_alarm_fail_when_a_link_is_missing(ctx, stop_after, message):
    build_alarm(ctx, stop_after)
    findings = monitoring.check_root_alarm(ctx)
    assert statuses(findings) == ["FAIL"]
    assert message in findings[0].detail


def test_root_alarm_fail_without_trail(ctx):
    assert statuses(monitoring.check_root_alarm(ctx)) == ["FAIL"]


def test_root_alarm_fail_with_wrong_filter(ctx):
    build_alarm(ctx, pattern='{ $.eventName = "ConsoleLogin" }')
    assert statuses(monitoring.check_root_alarm(ctx)) == ["FAIL"]


def test_pending_subscriptions_do_not_count():
    assert monitoring.count_confirmed([{"SubscriptionArn": "PendingConfirmation"}]) == 0


def test_email_addresses_are_not_saved(ctx):
    build_alarm(ctx)
    monitoring.check_root_alarm(ctx)
    saved = "".join(p.read_text() for p in ctx.evidence.folder.iterdir())
    assert "person@example.com" not in saved


def test_trail_that_logs_to_another_account_is_manual(ctx, monkeypatch):
    trail = {
        "IsMultiRegionTrail": True,
        "CloudWatchLogsLogGroupArn": "arn:aws:logs:us-east-2:999999999999:log-group:central:*",
    }
    monkeypatch.setattr(monitoring, "get_trails", lambda ctx: ([trail], "E001"))
    assert statuses(monitoring.check_root_alarm(ctx)) == ["MANUAL"]
