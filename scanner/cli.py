import argparse
from collections import Counter
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from scanner.catalog import load_catalog, load_frameworks
from scanner.context import ScanContext
from scanner.decisions import DecisionError, load_decisions
from scanner.evidence import EvidenceStore, verify_evidence
from scanner.history import History
from scanner.redact import Redactor
from scanner.reports.evidence_report import write_evidence_report
from scanner.reports.findings import write_findings_csv, write_findings_json
from scanner.reports.poam import write_poam
from scanner.reports.risk_register import write_risk_register_csv, write_risk_register_xlsx
from scanner.runner import run_checks
from scanner.scoring import CLOSED, build_risks


def scan(session, region, out, decisions_path=None, redact=False, simulated=False, run_id=None):
    """Run the whole scan and write every report. Returns the run folder, findings and risks."""
    frameworks = load_frameworks()
    catalog = load_catalog(frameworks)
    decisions = load_decisions(decisions_path, catalog) if decisions_path else {}

    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)

    # sign in first, so a login problem does not leave an empty folder behind
    ctx = ScanContext(session, region, evidence=None)
    run_id = run_id or ctx.now.strftime("%Y%m%dT%H%M%S%fZ")
    run_folder = out / run_id
    ctx.evidence = EvidenceStore(run_folder / "evidence")

    findings = run_checks(ctx)
    manifest_hash = ctx.evidence.write_manifest()

    history = History(out / "history.db")
    previous = history.last_risks(ctx.account_id, region)
    risks = build_risks(findings, catalog, frameworks, decisions, previous, ctx.now.date())
    history.save(run_id, ctx.account_id, region, manifest_hash, risks)

    account = ctx.account_id
    if redact:
        redactor = Redactor()
        findings = redactor.findings(findings)
        risks = redactor.risks(risks)
        account = "REDACTED"

    write_findings_json(findings, run_folder / "findings.json")
    write_findings_csv(findings, run_folder / "findings.csv")
    write_risk_register_xlsx(risks, run_folder / "risk_register.xlsx")
    write_risk_register_csv(risks, run_folder / "risk_register.csv")
    write_poam(risks, run_folder / "poam.csv", ctx.now.date())
    write_evidence_report(
        run_folder / "evidence_report.html", findings, risks, catalog, frameworks, ctx.evidence.items,
        scan={
            "account": account,
            "region": region,
            "time": ctx.now.strftime("%Y-%m-%d %H:%M UTC"),
            "run_id": run_id,
            "manifest_hash": manifest_hash,
            "simulated": simulated,
        },
    )
    return run_folder, findings, risks


def print_summary(run_folder, findings, risks):
    counts = Counter(f.status for f in findings)
    print("\nResults: " + ", ".join(f"{count} {status}" for status, count in counts.most_common()))

    print("\nRisks")
    if not risks:
        print("  none found")
    for risk in risks:
        change = ""
        if risk.previous_score and risk.previous_score != risk.score:
            change = f"  (was {risk.previous_score})"
        print(f"  {risk.risk_id}  {risk.score:>2}  {risk.rating:<7} {risk.status:<12} {risk.title}{change}")
    print(f"  Total open score: {sum(r.score for r in risks if r.status != CLOSED)}")

    not_tested = [f for f in findings if f.status in ("ERROR", "MANUAL")]
    if not_tested:
        print("\nNot tested, look at these by hand")
        for finding in not_tested:
            print(f"  {finding.check_id}: {finding.detail}")
    print(f"\nReports saved in {run_folder}")


def scan_command(args):
    try:
        session = boto3.Session(profile_name=args.profile)
        region = args.region or session.region_name
        if not region:
            print("No region set. Add --region, for example --region us-east-2")
            return 1
        result = scan(session, region, args.out, args.decisions, args.redact)
    except DecisionError as error:
        print(f"Problem in the decisions file: {error}")
        return 1
    except (BotoCoreError, ClientError) as error:
        print(f"Could not sign in to AWS: {error}")
        print("Sign in again with aws login or aws sso login. The steps are in docs/run-guide.md")
        return 1
    print_summary(*result)
    return 0


def verify_command(args):
    run_folder = Path(args.run_folder)
    expected = None
    history_file = run_folder.resolve().parent / "history.db"
    if history_file.exists():
        expected = History(history_file).manifest_hash(run_folder.resolve().name)

    problems = verify_evidence(run_folder / "evidence", expected)
    for problem in problems:
        print(f"PROBLEM: {problem}")
    if problems:
        return 1
    print("Evidence matches the manifest.")
    if expected is None:
        print("The manifest itself could not be checked, because history.db has no record of this run.")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="scanner", description="Read-only AWS compliance scanner")
    commands = parser.add_subparsers(dest="command", required=True)

    scan_parser = commands.add_parser("scan", help="run the checks and write the reports")
    scan_parser.add_argument("--profile", help="AWS profile name from your AWS config file")
    scan_parser.add_argument("--region", help="AWS region, for example us-east-2")
    scan_parser.add_argument("--out", default="output", help="folder for the reports (default: output)")
    scan_parser.add_argument("--decisions", help="YAML file with an owner and treatment for each risk")
    scan_parser.add_argument("--redact", action="store_true", help="hide account IDs and names in the reports")
    scan_parser.set_defaults(function=scan_command)

    verify_parser = commands.add_parser("verify", help="check that the evidence was not changed")
    verify_parser.add_argument("run_folder", help="for example output/20270105T150000000000Z")
    verify_parser.set_defaults(function=verify_command)

    args = parser.parse_args(argv)
    return args.function(args)
