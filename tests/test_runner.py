from botocore.exceptions import ClientError, EndpointConnectionError

from scanner.checks import ALL_CHECKS
from scanner.runner import run_checks


def test_access_denied_becomes_an_error(ctx):
    def denied(ctx):
        raise ClientError({"Error": {"Code": "AccessDenied"}}, "ListUsers")

    def offline(ctx):
        raise EndpointConnectionError(endpoint_url="https://example.com")

    findings = run_checks(ctx, {"one": denied, "two": offline, "iam-root-mfa": ALL_CHECKS["iam-root-mfa"]})
    assert [f.status for f in findings] == ["ERROR", "ERROR", "FAIL"]
    assert "AccessDenied" in findings[0].detail
