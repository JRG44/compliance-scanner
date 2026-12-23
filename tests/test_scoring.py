from datetime import date

import pytest

from scanner.catalog import load_catalog, load_frameworks
from scanner.decisions import DecisionError, load_decisions
from scanner.models import Finding
from scanner.scoring import build_risks, rate

FRAMEWORKS = load_frameworks()
CATALOG = load_catalog(FRAMEWORKS)
TODAY = date(2027, 1, 10)


def result(status, check_id="ec2-open-admin-ports", resource="sg-1", **extra):
    return Finding(check_id, status, resource, "detail", **extra)


def risks_for(*findings, **options):
    return build_risks(findings, CATALOG, FRAMEWORKS, today=TODAY, **options)


@pytest.mark.parametrize("score, rating", [
    (1, "Low"), (6, "Low"), (8, "Medium"), (12, "Medium"), (15, "High"), (25, "High"),
])
def test_rating_edges(score, rating):
    assert rate(score) == rating


def test_many_resources_are_one_risk():
    risks = risks_for(result("FAIL"), result("FAIL", resource="sg-2"), result("PASS", resource="sg-3"))
    assert len(risks) == 1
    assert risks[0].resources == ["sg-1", "sg-2"]
    assert (risks[0].likelihood, risks[0].impact, risks[0].score, risks[0].rating) == (4, 4, 16, "High")
    assert risks[0].target_date == "2027-02-09"


def test_exposed_and_confidential_raise_the_score():
    assert risks_for(result("FAIL", internet_facing=True))[0].score == 20
    assert risks_for(result("FAIL", internet_facing=True, confidential=True))[0].score == 25


def test_only_failed_resources_raise_the_score():
    assert risks_for(result("FAIL"), result("PASS", resource="sg-2", internet_facing=True))[0].score == 16


def test_scores_stop_at_five():
    risk = risks_for(result("FAIL", check_id="iam-root-mfa", confidential=True))[0]
    assert risk.impact == 5


def test_pass_makes_no_risk():
    assert risks_for(result("PASS")) == []


BEFORE = {"ec2-open-admin-ports": {"score": 16, "first_seen": "2026-12-01", "status": "Open"}}


def test_fixed_risk_is_closed():
    risk = risks_for(result("PASS"), previous=BEFORE)[0]
    assert (risk.status, risk.score, risk.previous_score) == ("Closed", 0, 16)


def test_error_does_not_close_a_risk():
    risk = risks_for(result("ERROR"), previous=BEFORE)[0]
    assert (risk.status, risk.score) == ("Not retested", 16)


def test_target_date_does_not_move_when_scanning_again():
    risk = risks_for(result("FAIL"), previous=BEFORE)[0]
    assert (risk.first_seen, risk.target_date) == ("2026-12-01", "2026-12-31")


def test_closed_risk_drops_off_and_can_come_back_as_new():
    closed = {"ec2-open-admin-ports": {"score": 0, "first_seen": "2026-12-01", "status": "Closed"}}
    assert risks_for(result("PASS"), previous=closed) == []
    assert risks_for(result("FAIL"), previous=closed)[0].first_seen == "2027-01-10"


# decisions file

def read_decisions(tmp_path, text):
    path = tmp_path / "decisions.yaml"
    path.write_text(text, encoding="utf-8")
    return load_decisions(path, CATALOG)


def test_accepted_risk_stays_in_the_register(tmp_path):
    decisions = read_decisions(tmp_path, "ec2-open-admin-ports: {treatment: accept, owner: Joey, reason: Lab only}")
    risk = risks_for(result("FAIL"), decisions=decisions)[0]
    assert (risk.status, risk.owner, risk.score) == ("Accepted", "Joey", 16)


@pytest.mark.parametrize("text, message", [
    ("ec2-open-admin-ports: {treatment: accept}", "write a reason"),
    ("ec2-open-admin-ports: {treatment: ignore}", "has to be one of"),
    ("ec2-open-port: {treatment: mitigate}", "is not a check"),
    ("ec2-open-admin-ports: {target_date: soon}", "has to look like"),
])
def test_bad_decisions_are_caught(tmp_path, text, message):
    with pytest.raises(DecisionError, match=message):
        read_decisions(tmp_path, text)


def test_example_decisions_file_is_valid():
    assert load_decisions("risk_decisions.example.yaml", CATALOG)
