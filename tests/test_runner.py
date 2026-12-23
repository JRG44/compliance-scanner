from botocore.exceptions import ClientError, EndpointConnectionError

from scanner.catalog import load_catalog, load_frameworks
from scanner.checks import ALL_CHECKS
from scanner.runner import run_checks


def test_every_check_is_in_the_catalog():
    assert list(load_catalog(load_frameworks())) == list(ALL_CHECKS)


def test_every_check_runs_and_has_evidence(ctx):
    findings = run_checks(ctx)
    assert {f.check_id for f in findings} == set(ALL_CHECKS)
    assert all(f.status in ("PASS", "FAIL", "N/A") for f in findings)
    assert all(f.evidence_ids for f in findings)


def test_access_denied_becomes_an_error(ctx):
    def denied(ctx):
        raise ClientError({"Error": {"Code": "AccessDenied"}}, "ListUsers")

    def offline(ctx):
        raise EndpointConnectionError(endpoint_url="https://example.com")

    findings = run_checks(ctx, {"one": denied, "two": offline, "iam-root-mfa": ALL_CHECKS["iam-root-mfa"]})
    assert [f.status for f in findings] == ["ERROR", "ERROR", "FAIL"]
    assert "AccessDenied" in findings[0].detail
