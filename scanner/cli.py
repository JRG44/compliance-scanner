import argparse
from collections import Counter
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from scanner.context import ScanContext
from scanner.evidence import EvidenceStore, verify_evidence
from scanner.reports.findings import write_findings_csv, write_findings_json
from scanner.runner import run_checks


def scan(session, region, out):
    """Run the scan and write the results. Returns the run folder and findings."""
    # sign in first, so a login problem does not leave an empty folder behind
    ctx = ScanContext(session, region, evidence=None)
    run_folder = Path(out) / ctx.now.strftime("%Y%m%dT%H%M%S%fZ")
    ctx.evidence = EvidenceStore(run_folder / "evidence")

    findings = run_checks(ctx)
    ctx.evidence.write_manifest()
    write_findings_json(findings, run_folder / "findings.json")
    write_findings_csv(findings, run_folder / "findings.csv")
    return run_folder, findings


def print_summary(run_folder, findings):
    counts = Counter(f.status for f in findings)
    print("\nResults: " + ", ".join(f"{count} {status}" for status, count in counts.most_common()))
    for finding in findings:
        print(f"  {finding.status:<6} {finding.check_id}: {finding.detail}")
    print(f"\nReports saved in {run_folder}")


def scan_command(args):
    try:
        session = boto3.Session(profile_name=args.profile)
        region = args.region or session.region_name
        if not region:
            print("No region set. Add --region, for example --region us-east-2")
            return 1
        result = scan(session, region, args.out)
    except (BotoCoreError, ClientError) as error:
        print(f"Could not sign in to AWS: {error}")
        return 1
    print_summary(*result)
    return 0


def verify_command(args):
    problems = verify_evidence(Path(args.run_folder) / "evidence")
    for problem in problems:
        print(f"PROBLEM: {problem}")
    if problems:
        return 1
    print("Evidence matches the manifest.")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="scanner", description="Read-only AWS compliance scanner")
    commands = parser.add_subparsers(dest="command", required=True)

    scan_parser = commands.add_parser("scan", help="run the checks and write the reports")
    scan_parser.add_argument("--profile", help="AWS profile name from your AWS config file")
    scan_parser.add_argument("--region", help="AWS region, for example us-east-2")
    scan_parser.add_argument("--out", default="output", help="folder for the reports (default: output)")
    scan_parser.set_defaults(function=scan_command)

    verify_parser = commands.add_parser("verify", help="check that the evidence was not changed")
    verify_parser.add_argument("run_folder", help="for example output/20270105T150000000000Z")
    verify_parser.set_defaults(function=verify_command)

    args = parser.parse_args(argv)
    return args.function(args)
