"""CIS section 4: Monitoring."""

from scanner.checks.logs import get_trails
from scanner.models import FAIL, MANUAL, PASS

# The filter CIS gives for root activity, split into its three parts with the spaces removed.
ROOT_FILTER_PARTS = [
    '$.userIdentity.type="Root"',
    "$.userIdentity.invokedByNOTEXISTS",
    '$.eventType!="AwsServiceEvent"',
]


def is_root_filter(pattern):
    text = "".join(pattern.split())
    return all(part in text for part in ROOT_FILTER_PARTS) and "||" not in text


def count_confirmed(subscriptions):
    # until someone clicks the confirm link, the ARN is just the text PendingConfirmation
    return sum(1 for s in subscriptions if s["SubscriptionArn"].startswith("arn:"))


def check_root_alarm(ctx):
    """Follows the chain: trail -> log group -> metric filter -> alarm -> person who gets the email."""
    check_id = "monitoring-root-alarm"
    trails, trail_evidence = get_trails(ctx)
    evidence = [trail_evidence]
    problem = "No multi-region trail sends its events to CloudWatch Logs"

    for trail in trails:
        log_group_arn = trail.get("CloudWatchLogsLogGroupArn")
        if not (trail.get("IsMultiRegionTrail") and log_group_arn):
            continue

        # arn:aws:logs:REGION:ACCOUNT:log-group:NAME:*
        parts = log_group_arn.split(":")
        region, account, log_group = parts[3], parts[4], parts[6]
        if account != ctx.account_id:
            detail = "The trail logs to another account, so check the root alarm in that account"
            return [ctx.finding(check_id, MANUAL, ctx.account_name, detail, evidence)]

        logs = ctx.client("logs", region)
        filters = []
        for page in logs.get_paginator("describe_metric_filters").paginate(logGroupName=log_group):
            filters += page["metricFilters"]
        evidence.append(ctx.save_evidence("logs:DescribeMetricFilters", {"metricFilters": filters}))

        metrics = set()
        for f in filters:
            if is_root_filter(f.get("filterPattern", "")):
                for m in f["metricTransformations"]:
                    metrics.add((m["metricNamespace"], m["metricName"]))
        if not metrics:
            problem = "No metric filter looks for root user activity"
            continue

        alarms = []
        for page in ctx.client("cloudwatch", region).get_paginator("describe_alarms").paginate():
            for alarm in page["MetricAlarms"]:
                if (alarm.get("Namespace"), alarm.get("MetricName")) in metrics:
                    alarms.append(alarm)
        evidence.append(ctx.save_evidence("cloudwatch:DescribeAlarms", {"MetricAlarms": alarms}))
        if not alarms:
            problem = "There is a root metric filter but no alarm uses it"
            continue

        problem = "The root alarm does not notify anyone"
        for alarm in alarms:
            for action in alarm.get("AlarmActions", []):
                if not (alarm.get("ActionsEnabled") and ":sns:" in action):
                    continue
                topic = ctx.client("sns", region).list_subscriptions_by_topic(TopicArn=action)
                confirmed = count_confirmed(topic["Subscriptions"])
                # only the count is saved, because the full answer has people's email addresses in it
                evidence.append(ctx.save_evidence(
                    "sns:ListSubscriptionsByTopic", {"TopicArn": action, "ConfirmedSubscribers": confirmed}
                ))
                if confirmed > 0:
                    detail = "Root activity triggers an alarm that notifies a confirmed subscriber"
                    return [ctx.finding(check_id, PASS, alarm["AlarmArn"], detail, evidence)]

    return [ctx.finding(check_id, FAIL, ctx.account_name, problem, evidence)]
