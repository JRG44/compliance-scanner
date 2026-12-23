import csv
from datetime import date

from openpyxl import load_workbook

from scanner.catalog import load_catalog, load_frameworks
from scanner.models import Finding
from scanner.reports import safe_cell
from scanner.reports.risk_register import write_risk_register_csv, write_risk_register_xlsx
from scanner.scoring import build_risks

FRAMEWORKS = load_frameworks()
CATALOG = load_catalog(FRAMEWORKS)
TODAY = date(2027, 1, 10)

FINDINGS = [
    Finding("iam-root-mfa", "FAIL", "arn:aws:iam::123456789012:root", "Root user does not have MFA enabled", ["E001"]),
    Finding("iam-user-mfa", "PASS", "arn:aws:iam::123456789012:user/joey", "Console user has MFA", ["E002"]),
    Finding("config-recorder", "FAIL", "account 123456789012", "AWS Config is not recording", ["E003"]),
    Finding("s3-require-tls", "ERROR", "arn:aws:s3:::secret-bucket", "Could not read the bucket settings"),
]


def make_risks(**options):
    return build_risks(FINDINGS, CATALOG, FRAMEWORKS, today=TODAY, **options)


def read_csv(path):
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def test_register_files_match(tmp_path):
    risks = make_risks()
    write_risk_register_csv(risks, tmp_path / "r.csv")
    write_risk_register_xlsx(risks, tmp_path / "r.xlsx")
    rows = read_csv(tmp_path / "r.csv")
    sheet = load_workbook(tmp_path / "r.xlsx")["Risk register"]

    assert [r["Risk ID"] for r in rows] == ["R-01", "R-12"]
    assert [sheet.cell(n, 1).value for n in (2, 3)] == ["R-01", "R-12"]
    assert rows[0]["Score"] == "15"
    assert "NYDFS 500: 500.12" in rows[0]["Mapped controls"]


def test_spreadsheet_formulas_are_turned_off():
    assert safe_cell("=HYPERLINK(1)") == "'=HYPERLINK(1)"
    assert safe_cell("normal") == "normal"
