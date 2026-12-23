"""CIS section 3: Logging (CloudTrail and AWS Config)."""

from scanner.models import FAIL, PASS


def get_trails(ctx):
    """All trails that cover this region, including ones that were created in another region."""
    trails = ctx.client("cloudtrail").describe_trails(includeShadowTrails=True)["trailList"]
    evidence = ctx.save_evidence("cloudtrail:DescribeTrails", {"trailList": trails})
    return trails, evidence


def logs_all_management_events(selectors):
    """CloudTrail has an older and a newer selector format, so both are handled."""
    for selector in selectors.get("EventSelectors") or []:
        if selector.get("ReadWriteType") == "All" and selector.get("IncludeManagementEvents"):
            return True
    for selector in selectors.get("AdvancedEventSelectors") or []:
        fields = {f["Field"]: f for f in selector["FieldSelectors"]}
        # a readOnly field would mean only reads or only writes are logged
        if fields.get("eventCategory", {}).get("Equals") == ["Management"] and "readOnly" not in fields:
            return True
    return False


def check_cloudtrail_enabled(ctx):
    check_id = "cloudtrail-multi-region"
    trails, trail_evidence = get_trails(ctx)
    evidence = [trail_evidence]
    for trail in trails:
        if not trail.get("IsMultiRegionTrail"):
            continue
        cloudtrail = ctx.client("cloudtrail", trail["HomeRegion"])
        status = cloudtrail.get_trail_status(Name=trail["TrailARN"])
        selectors = cloudtrail.get_event_selectors(TrailName=trail["TrailARN"])
        evidence.append(ctx.save_evidence("cloudtrail:GetTrailStatus", status))
        evidence.append(ctx.save_evidence("cloudtrail:GetEventSelectors", selectors))
        if status["IsLogging"] and logs_all_management_events(selectors):
            detail = "Multi-region trail is on and records all management events"
            return [ctx.finding(check_id, PASS, trail["TrailARN"], detail, evidence)]

    detail = "No multi-region trail is recording all management events"
    return [ctx.finding(check_id, FAIL, ctx.account_name, detail, evidence)]


def check_log_validation(ctx):
    check_id = "cloudtrail-log-validation"
    trails, evidence = get_trails(ctx)
    if not trails:
        detail = "There is no trail, so there are no log files to validate"
        return [ctx.finding(check_id, FAIL, ctx.account_name, detail, [evidence])]

    findings = []
    for trail in trails:
        if trail.get("LogFileValidationEnabled"):
            status, detail = PASS, "Log file validation is on"
        else:
            status, detail = FAIL, "Log file validation is off, so changed logs would go unnoticed"
        findings.append(ctx.finding(check_id, status, trail["TrailARN"], detail, [evidence]))
    return findings


def check_config_recorder(ctx):
    check_id = "config-recorder"
    config = ctx.client("config")
    recorders = config.describe_configuration_recorders()["ConfigurationRecorders"]
    statuses = config.describe_configuration_recorder_status()["ConfigurationRecordersStatus"]
    evidence = [
        ctx.save_evidence("config:DescribeConfigurationRecorders", {"ConfigurationRecorders": recorders}),
        ctx.save_evidence("config:DescribeConfigurationRecorderStatus", {"ConfigurationRecordersStatus": statuses}),
    ]
    recording = {s["name"] for s in statuses if s.get("recording")}

    status, detail = FAIL, "AWS Config is not recording in this region"
    for recorder in recorders:
        if recorder["name"] not in recording:
            continue
        if recorder.get("recordingGroup", {}).get("allSupported"):
            status, detail = PASS, "AWS Config is recording all supported resource types"
            break
        detail = "AWS Config is recording, but not every resource type"
    return [ctx.finding(check_id, status, ctx.account_name, detail, evidence)]
