from dataclasses import dataclass, field

# The five results a check can give.
PASS = "PASS"
FAIL = "FAIL"
ERROR = "ERROR"      # the check could not run, so we do not know the answer
MANUAL = "MANUAL"    # a person has to look, the API can not tell us
NA = "N/A"           # nothing to test, for example there are no S3 buckets


@dataclass
class Finding:
    """One result for one resource."""

    check_id: str
    status: str
    resource: str
    detail: str
    evidence_ids: list = field(default_factory=list)
    account: str = ""
    region: str = ""
    timestamp: str = ""
    # these two raise the risk score later on
    internet_facing: bool = False
    confidential: bool = False
