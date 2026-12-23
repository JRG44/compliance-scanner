from conftest import REGION, statuses

from scanner.checks import logs


def make_trail(ctx, name="main", logging=True, **options):
    s3 = ctx.client("s3")
    s3.create_bucket(Bucket=f"{name}-logs", CreateBucketConfiguration={"LocationConstraint": REGION})
    settings = {"IsMultiRegionTrail": True, "EnableLogFileValidation": True, "IncludeGlobalServiceEvents": True}
    settings.update(options)
    cloudtrail = ctx.client("cloudtrail")
    cloudtrail.create_trail(Name=name, S3BucketName=f"{name}-logs", **settings)
    if logging:
        cloudtrail.start_logging(Name=name)
    cloudtrail.put_event_selectors(
        TrailName=name, EventSelectors=[{"ReadWriteType": "All", "IncludeManagementEvents": True}]
    )
    return cloudtrail


def test_cloudtrail_pass(ctx):
    make_trail(ctx)
    assert statuses(logs.check_cloudtrail_enabled(ctx)) == ["PASS"]


def test_cloudtrail_fail_without_trail(ctx):
    assert statuses(logs.check_cloudtrail_enabled(ctx)) == ["FAIL"]


def test_cloudtrail_fail_when_stopped(ctx):
    make_trail(ctx, logging=False)
    assert statuses(logs.check_cloudtrail_enabled(ctx)) == ["FAIL"]


def test_cloudtrail_fail_when_single_region(ctx):
    make_trail(ctx, IsMultiRegionTrail=False)
    assert statuses(logs.check_cloudtrail_enabled(ctx)) == ["FAIL"]


def test_cloudtrail_fail_when_only_writes_are_logged(ctx):
    cloudtrail = make_trail(ctx)
    cloudtrail.put_event_selectors(
        TrailName="main", EventSelectors=[{"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True}]
    )
    assert statuses(logs.check_cloudtrail_enabled(ctx)) == ["FAIL"]


def test_newer_event_selectors():
    management = {"Field": "eventCategory", "Equals": ["Management"]}
    read_only = {"Field": "readOnly", "Equals": ["true"]}
    data = {"Field": "eventCategory", "Equals": ["Data"]}

    def selectors(*fields):
        return {"AdvancedEventSelectors": [{"FieldSelectors": list(fields)}]}

    assert logs.logs_all_management_events(selectors(management))
    assert not logs.logs_all_management_events(selectors(management, read_only))
    assert not logs.logs_all_management_events(selectors(data))


def test_log_validation(ctx):
    make_trail(ctx, "good")
    make_trail(ctx, "bad", EnableLogFileValidation=False)
    results = {f.resource.split("/")[-1]: f.status for f in logs.check_log_validation(ctx)}
    assert results == {"good": "PASS", "bad": "FAIL"}


def test_log_validation_fail_without_trail(ctx):
    assert statuses(logs.check_log_validation(ctx)) == ["FAIL"]


def make_recorder(ctx, group, start=True):
    config = ctx.client("config")
    config.put_configuration_recorder(ConfigurationRecorder={
        "name": "default", "roleARN": f"arn:aws:iam::{ctx.account_id}:role/config", "recordingGroup": group,
    })
    config.put_delivery_channel(DeliveryChannel={"name": "default", "s3BucketName": "config-logs"})
    if start:
        config.start_configuration_recorder(ConfigurationRecorderName="default")


ALL_TYPES = {"allSupported": True, "includeGlobalResourceTypes": True}


def test_config_recorder_pass(ctx):
    make_recorder(ctx, ALL_TYPES)
    assert statuses(logs.check_config_recorder(ctx)) == ["PASS"]


def test_config_recorder_fail_without_recorder(ctx):
    assert statuses(logs.check_config_recorder(ctx)) == ["FAIL"]


def test_config_recorder_fail_when_stopped(ctx):
    make_recorder(ctx, ALL_TYPES, start=False)
    assert statuses(logs.check_config_recorder(ctx)) == ["FAIL"]


def test_config_recorder_fail_when_partial(ctx):
    make_recorder(ctx, {
        "allSupported": False, "includeGlobalResourceTypes": False, "resourceTypes": ["AWS::EC2::Instance"],
    })
    findings = logs.check_config_recorder(ctx)
    assert statuses(findings) == ["FAIL"]
    assert "not every resource type" in findings[0].detail
