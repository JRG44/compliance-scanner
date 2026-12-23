import csv
from datetime import date

from openpyxl import load_workbook

from scanner.catalog import load_catalog, load_frameworks
from scanner.models import Finding
from scanner.redact import Redactor
from scanner.reports import safe_cell
from scanner.reports.evidence_report import build_controls, control_status, write_evidence_report
from scanner.reports.poam import write_poam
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


def result(status):
    return Finding("x", status, "r", "d")


def test_control_status():
    assert control_status([result("PASS"), result("FAIL"), result("ERROR")]) == "FAIL"
    assert control_status([result("PASS"), result("ERROR")]) == "Not tested"
    assert control_status([result("PASS"), result("N/A")]) == "PASS"
    assert control_status([result("N/A")]) == "N/A"
    assert control_status([]) == "Not tested"


def test_pass_rate_leaves_out_what_was_not_tested():
    nydfs = next(f for f in build_controls(FINDINGS, CATALOG, FRAMEWORKS) if "NYDFS" in f["name"])
    # 500.12 fails because of root MFA, 500.13 fails because of Config, nothing passes
    assert nydfs["tested"] == 2
    assert nydfs["pass_rate"] == "0%"
    assert nydfs["counts"]["Not automatable"] == 4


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


def test_poam_only_has_risks_we_plan_to_fix(tmp_path):
    risks = make_risks(decisions={"config-recorder": {"treatment": "accept", "reason": "cost"}})
    write_poam(risks, tmp_path / "poam.csv", TODAY)
    rows = read_csv(tmp_path / "poam.csv")
    assert [r["POA&M ID"] for r in rows] == ["P-01"]
    assert rows[0]["Status"] == "Open"


def test_poam_shows_overdue_items(tmp_path):
    write_poam(make_risks(), tmp_path / "poam.csv", date(2027, 6, 1))
    assert read_csv(tmp_path / "poam.csv")[0]["Status"] == "Overdue"


def write_html(path, findings, risks):
    scan = {"account": "x", "region": "us-east-2", "time": "now", "run_id": "1", "manifest_hash": "abc"}
    write_evidence_report(path, findings, risks, CATALOG, FRAMEWORKS, [], scan)
    return path.read_text(encoding="utf-8")


def test_evidence_report(tmp_path):
    html = write_html(tmp_path / "report.html", FINDINGS, make_risks())
    assert "500.12 Multi-factor authentication" in html
    assert "Not automatable" in html
    assert "1 result(s) could not be tested" in html
    assert "Sample data" not in html


def test_report_escapes_html(tmp_path):
    bad = Finding("iam-root-mfa", "FAIL", "<script>alert(1)</script>", "x")
    assert "<script>" not in write_html(tmp_path / "report.html", [bad], [])


def test_spreadsheet_formulas_are_turned_off():
    assert safe_cell("=HYPERLINK(1)") == "'=HYPERLINK(1)"
    assert safe_cell("normal") == "normal"


def test_redaction_hides_names_everywhere(tmp_path):
    redactor = Redactor()
    findings = redactor.findings(FINDINGS)
    risks = redactor.risks(make_risks())
    html = write_html(tmp_path / "report.html", findings, risks)
    write_risk_register_csv(risks, tmp_path / "r.csv")
    text = html + (tmp_path / "r.csv").read_text(encoding="utf-8")
    for secret in ["123456789012", "joey", "secret-bucket"]:
        assert secret not in text
    assert "user-1" in html
