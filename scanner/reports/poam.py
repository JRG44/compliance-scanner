import csv
from datetime import date

from scanner.reports import controls_text, safe_cell
from scanner.scoring import CLOSED

COLUMNS = [
    "POA&M ID", "Weakness", "Mapped controls", "Affected resources", "Rating", "Point of contact",
    "Resources needed", "Date found", "Scheduled completion", "Milestones", "Status",
]


def poam_status(risk, today):
    if risk.target_date and date.fromisoformat(risk.target_date) < today:
        return "Overdue"
    return risk.status


def write_poam(risks, path, today=None):
    """One row for each open risk that we plan to fix. Accepted risks stay in the register only."""
    today = today or date.today()
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(COLUMNS)
        for risk in risks:
            if risk.treatment != "mitigate" or risk.status == CLOSED:
                continue
            row = [
                risk.risk_id.replace("R-", "P-"),
                f"{risk.title}. {risk.description}",
                controls_text(risk.controls),
                " | ".join(risk.resources),
                risk.rating,
                risk.owner,
                risk.effort,
                risk.first_seen,
                risk.target_date,
                f"1. {risk.fix} 2. Scan again to confirm the check passes.",
                poam_status(risk, today),
            ]
            writer.writerow([safe_cell(value) for value in row])
