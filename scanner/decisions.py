from datetime import date
from pathlib import Path

import yaml

TREATMENTS = ["mitigate", "accept", "transfer", "avoid"]


class DecisionError(Exception):
    pass


def load_decisions(path, catalog):
    """Read the file where a person decides what to do about each risk.

    The scanner finds problems, but only a person can accept one.
    """
    path = Path(path)
    if not path.exists():
        raise DecisionError(f"{path} was not found")

    decisions = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    for check_id, decision in decisions.items():
        if check_id not in catalog:
            raise DecisionError(f"{check_id} is not a check, look for a typo")
        treatment = decision.get("treatment", "mitigate")
        if treatment not in TREATMENTS:
            raise DecisionError(f"{check_id}: treatment has to be one of {', '.join(TREATMENTS)}")
        if treatment != "mitigate" and not decision.get("reason"):
            raise DecisionError(f"{check_id}: write a reason when the treatment is {treatment}")
        target = decision.get("target_date")
        if target is not None and not isinstance(target, date):
            raise DecisionError(f"{check_id}: target_date has to look like 2027-01-31")
    return decisions
