import csv

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from scanner.reports import controls_text, safe_cell

# column name and width in the spreadsheet
COLUMNS = [
    ("Risk ID", 9), ("Title", 34), ("Description", 44), ("Check", 26), ("CIS v5.0.0", 11),
    ("Affected", 10), ("Resources", 48), ("Likelihood", 11), ("Impact", 9), ("Score", 8),
    ("Previous score", 10), ("Rating", 10), ("Treatment", 12), ("Reason", 34), ("Owner", 16),
    ("First seen", 12), ("Target date", 12), ("Status", 14), ("Mapped controls", 46),
]
COLORS = {"High": "F8CBAD", "Medium": "FFE699", "Low": "C6E0B4"}

SCORING_NOTES = [
    "Score = likelihood x impact, both from 1 to 5.",
    "The defaults for each check are in scanner/mapping/controls.yaml, so anyone can see and question them.",
    "Likelihood goes up by 1 if a failed resource is attached to a public IP address.",
    "Impact goes up by 1 if a failed resource is tagged data-class=confidential.",
    "Both stop at 5.",
    "1 to 6 is low, 8 to 12 is medium, 15 to 25 is high.",
    "One failed check is one risk. Ten open security groups are one risk with ten resources.",
    "Target date for risks we plan to fix is the first seen date plus 30 days for high, 90 for medium and 180 for low.",
    "Closed means the last scan found it and this scan did not.",
    "Not retested means the check could not run this time, so the old score stays.",
]


def risk_row(risk):
    return [
        risk.risk_id, risk.title, risk.description, risk.check_id, ", ".join(risk.cis),
        len(risk.resources), "\n".join(risk.resources), risk.likelihood, risk.impact, risk.score,
        risk.previous_score, risk.rating, risk.treatment, risk.reason, risk.owner,
        risk.first_seen, risk.target_date, risk.status, controls_text(risk.controls),
    ]


def clean(row):
    return [safe_cell(value) if isinstance(value, str) else value for value in row]


def write_risk_register_csv(risks, path):
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([name for name, _ in COLUMNS])
        writer.writerows(clean(risk_row(risk)) for risk in risks)


def write_risk_register_xlsx(risks, path):
    book = Workbook()
    sheet = book.active
    sheet.title = "Risk register"
    sheet.append([name for name, _ in COLUMNS])
    for risk in risks:
        sheet.append(clean(risk_row(risk)))

    header_fill = PatternFill("solid", fgColor="1F3864")
    for cell in sheet[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = header_fill
    for number, (_, width) in enumerate(COLUMNS, start=1):
        sheet.column_dimensions[get_column_letter(number)].width = width
    for row in sheet.iter_rows():
        for cell in row:
            cell.alignment = Alignment(wrap_text=True, vertical="top")

    rating_column = [name for name, _ in COLUMNS].index("Rating") + 1
    for row_number, risk in enumerate(risks, start=2):
        if risk.rating in COLORS:
            sheet.cell(row_number, rating_column).fill = PatternFill("solid", fgColor=COLORS[risk.rating])

    sheet.freeze_panes = "C2"
    sheet.auto_filter.ref = sheet.dimensions

    notes = book.create_sheet("How scoring works")
    notes.column_dimensions["A"].width = 100
    for line in SCORING_NOTES:
        notes.append([line])
    book.save(path)
