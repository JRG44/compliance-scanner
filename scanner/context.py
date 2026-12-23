from datetime import datetime, timezone

from scanner.models import Finding


class ScanContext:
    """Holds the things every check needs: the AWS session, region and evidence folder."""

    def __init__(self, session, region, evidence):
        self.session = session
        self.region = region
        self.evidence = evidence
        self.now = datetime.now(timezone.utc)
        self.cache = {}
        self.account_id = self.client("sts").get_caller_identity()["Account"]

    def client(self, service, region=None):
        return self.session.client(service, region_name=region or self.region)

    def save_evidence(self, api_call, response):
        """Save the raw AWS answer and return its evidence ID."""
        return self.evidence.save(api_call, response)

    def finding(self, check_id, status, resource, detail, evidence_ids=None, **extra):
        return Finding(
            check_id=check_id,
            status=status,
            resource=resource,
            detail=detail,
            evidence_ids=evidence_ids or [],
            account=self.account_id,
            region=self.region,
            timestamp=self.now.isoformat(timespec="seconds"),
            **extra,
        )

    @property
    def account_name(self):
        """Used as the resource when a setting covers the whole account."""
        return f"account {self.account_id}"

    @property
    def root_arn(self):
        return f"arn:aws:iam::{self.account_id}:root"
