from dataclasses import dataclass, field
from datetime import date, timedelta

from scanner.models import ERROR, FAIL, MANUAL

# How many days we give ourselves to fix a risk, based on its rating.
DAYS_TO_FIX = {"High": 30, "Medium": 90, "Low": 180}

OPEN = "Open"
ACCEPTED = "Accepted"
NOT_RETESTED = "Not retested"
CLOSED = "Closed"


@dataclass
class Risk:
    risk_id: str
    check_id: str
    title: str
    description: str
    cis: list
    controls: dict
    likelihood: int
    impact: int
    score: int
    rating: str
    treatment: str
    owner: str
    first_seen: str
    target_date: str
    status: str
    resources: list = field(default_factory=list)
    previous_score: int = 0
    reason: str = ""
    fix: str = ""
    effort: str = ""


def rate(score):
    if score >= 15:
        return "High"
    if score >= 8:
        return "Medium"
    return "Low"


def score_risk(entry, failed):
    """likelihood x impact, with one point added for exposed or confidential resources."""
    likelihood = entry["likelihood"]
    impact = entry["impact"]
    if any(f.internet_facing for f in failed):
        likelihood = min(likelihood + 1, 5)
    if any(f.confidential for f in failed):
        impact = min(impact + 1, 5)
    return likelihood, impact, likelihood * impact


def build_risks(findings, catalog, frameworks, decisions=None, previous=None, today=None):
    """Turn findings into risks. One failed check is one risk, no matter how many resources failed.

    previous is what the last scan saved: {check_id: {"score", "first_seen", "status"}}.
    """
    decisions = decisions or {}
    previous = previous or {}
    today = today or date.today()
    risks = []

    for number, (check_id, entry) in enumerate(catalog.items(), start=1):
        results = [f for f in findings if f.check_id == check_id]
        failed = [f for f in results if f.status == FAIL]
        unknown = any(f.status in (ERROR, MANUAL) for f in results)
        before = previous.get(check_id)
        if before and before["status"] == CLOSED:
            before = None    # it was already fixed, so a new failure is a new risk
        if not failed and not before:
            continue

        decision = decisions.get(check_id, {})
        treatment = decision.get("treatment", "mitigate")
        likelihood, impact, score = score_risk(entry, failed)

        if failed:
            status = ACCEPTED if treatment == "accept" else OPEN
        elif unknown or not results:
            status, score = NOT_RETESTED, before["score"]    # no proof it was fixed, so it stays
        else:
            status, score = CLOSED, 0

        first_seen = before["first_seen"] if before else today.isoformat()
        rating = rate(score) if status != CLOSED else "None"
        target = decision.get("target_date")
        if target is None and treatment == "mitigate" and rating in DAYS_TO_FIX:
            target = date.fromisoformat(first_seen) + timedelta(days=DAYS_TO_FIX[rating])

        risks.append(Risk(
            risk_id=f"R-{number:02d}",
            check_id=check_id,
            title=entry["problem"],
            description=entry["risk"],
            cis=entry["cis"],
            controls={name: entry[name] for name in frameworks},
            likelihood=likelihood,
            impact=impact,
            score=score,
            rating=rating,
            treatment=treatment,
            owner=decision.get("owner", "Unassigned"),
            first_seen=first_seen,
            target_date=target.isoformat() if target else "",
            status=status,
            resources=sorted({f.resource for f in failed}),
            previous_score=before["score"] if before else 0,
            reason=decision.get("reason", ""),
            fix=entry["fix"],
            effort=entry["effort"],
        ))
    return sorted(risks, key=lambda r: r.score, reverse=True)
