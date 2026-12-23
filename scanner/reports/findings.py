import csv
import json
from dataclasses import asdict

from scanner.reports import safe_cell

COLUMNS = ["check_id", "status", "resource", "detail", "account", "region", "timestamp", "evidence_ids"]


def write_findings_csv(findings, path):
    # newline="" is what the csv module asks for, without it Windows adds blank rows
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(COLUMNS)
        for finding in findings:
            row = asdict(finding)
            row["evidence_ids"] = " ".join(finding.evidence_ids)
            writer.writerow([safe_cell(row[column]) for column in COLUMNS])


def write_findings_json(findings, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump([asdict(finding) for finding in findings], f, indent=2)
