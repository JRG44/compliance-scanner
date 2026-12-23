import boto3
import pytest
from moto import mock_aws

from scanner.context import ScanContext
from scanner.evidence import EvidenceStore

REGION = "us-east-2"


@pytest.fixture
def aws(monkeypatch):
    """A fake AWS account in memory. Nothing in the tests touches real AWS."""
    # fake keys, so a mistake in a test can never use a real login
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_CONFIG_FILE", "does-not-exist")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", "does-not-exist")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    with mock_aws():
        yield boto3.Session(region_name=REGION)


@pytest.fixture
def ctx(aws, tmp_path):
    return ScanContext(aws, REGION, EvidenceStore(tmp_path / "evidence"))


def statuses(findings):
    return [f.status for f in findings]
