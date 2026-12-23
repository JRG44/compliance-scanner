# compliance-scanner

Scans an AWS account with 15 read-only checks and turns the results into what an auditor asks for: a risk register, a POA&M and hashed evidence mapped to NIST 800-53, SOC 2 and NYDFS 500.

![Evidence report made from sample data](docs/evidence-report.png)

*Made from a fake AWS account. See the full [sample output](docs/sample-output).*

## Why I built it

Scanners are good at listing findings, but a GRC team still has to work out which controls failed, how bad it is and how to prove it. This tool does that part, and it is honest about what it can not test.

## Try it without AWS

The demo uses a fake AWS account in memory, so you do not need a real one.

```
git clone https://github.com/JRG44/compliance-scanner.git
cd compliance-scanner
pip install -r requirements-dev.txt
python demo.py
```

To scan a real account, follow the [run guide](docs/run-guide.md). It covers Windows, Mac and Linux.

## What you get

| Output | What is in it |
|---|---|
| Risk register (XLSX, CSV) | One risk per failed check, scored by likelihood x impact, with treatment, owner and target date |
| Evidence report (HTML) | Every control, what tested it, the result for each resource and a link to the evidence |
| POA&M (CSV) | The fix, effort and due date for each open risk |
| Evidence (JSON) | What AWS answered, with a SHA-256 hash for each file |

If you scan again after fixing something, the risk shows as closed and the total score drops.

## How it works

```
AWS (read only) -> 15 checks -> findings + hashed evidence -> controls.yaml -> risk scoring -> reports
```

| Folder | What it does |
|---|---|
| `scanner/checks/` | One file for each CIS section. Each check is a small function that returns findings |
| `scanner/mapping/` | Which controls each check maps to and why. Adding a framework means editing YAML, not code |
| `scanner/scoring.py` | Turns findings into scored risks and compares them with the last scan |
| `scanner/reports/` | Writes the reports, all from the same findings |
| `iam/` | The read-only role |
| `monitoring/` | CloudFormation template that adds the logging and root alarm the scanner looks for |
| `lab/` | Terraform lab with four planted mistakes |
| `tests/` | pytest with moto, a fake AWS |

## Mapping and limits

The checks follow the CIS AWS Foundations Benchmark v5.0.0. The reason for each mapping, and the ones someone could argue with, are in [mapping-method.md](docs/mapping-method.md).

A pass means the settings looked right at the time of the scan. It does not mean an account is compliant. Policies, training and other things that need a person are marked as not automatable.

The tests use a fake AWS. The scanner has also been run on one real, small account in us-east-2, where all 15 checks finished without errors. That account had no IAM users or custom policies, so the parts that look at those have only been tested on the fake one.

## Security

- The role only has 24 read actions, and a test fails if the code calls anything that is not on the list.
- No access keys. The guide uses short sessions with `aws login`.
- If a check can not run it shows as an error, never as a pass.
- Reports stay on your computer, and `--redact` hides account IDs and names.

More in the [threat model](docs/threat-model.md).

## Ideas for later

- Scan more than one region
- Import findings from Prowler
- Linux checks for a homelab
- Run on a schedule with GitHub OIDC

## License

[MIT](LICENSE)
