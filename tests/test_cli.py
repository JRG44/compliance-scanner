from botocore.exceptions import NoCredentialsError
from conftest import REGION

from scanner import cli


def run_scan(tmp_path, *extra):
    return cli.main(["scan", "--region", REGION, "--out", str(tmp_path / "output"), *extra])


def run_folders(tmp_path):
    return sorted(p for p in (tmp_path / "output").iterdir() if p.is_dir())


def test_scan_then_verify(aws, tmp_path, capsys):
    assert run_scan(tmp_path) == 0
    folder = run_folders(tmp_path)[0]
    assert {p.name for p in folder.iterdir()} == {
        "evidence", "evidence_report.html", "findings.csv", "findings.json", "poam.csv",
        "risk_register.csv", "risk_register.xlsx",
    }
    assert cli.main(["verify", str(folder)]) == 0

    # change one evidence file and fix the manifest to match, the hash in history.db still catches it
    (folder / "evidence" / "manifest.json").write_text("[]")
    assert cli.main(["verify", str(folder)]) == 1
    assert "manifest.json was changed" in capsys.readouterr().out


def test_fix_shows_up_as_closed_in_the_next_scan(aws, tmp_path, capsys):
    run_scan(tmp_path)
    aws.client("ec2").enable_ebs_encryption_by_default()
    capsys.readouterr()
    run_scan(tmp_path)
    assert "Closed       New EBS volumes are not encrypted by default  (was 8)" in capsys.readouterr().out


def test_redacted_reports_do_not_have_the_account_id(aws, tmp_path):
    aws.client("iam").create_user(UserName="joey")
    aws.client("iam").create_login_profile(UserName="joey", Password="Not-a-real-password-1")
    run_scan(tmp_path, "--redact")
    for path in run_folders(tmp_path)[0].iterdir():
        if path.suffix in (".html", ".csv", ".json"):
            text = path.read_text(encoding="utf-8")
            assert "123456789012" not in text
            assert "joey" not in text


def test_no_login_gives_a_clear_message(aws, tmp_path, monkeypatch, capsys):
    def no_login(*args, **kwargs):
        raise NoCredentialsError()

    monkeypatch.setattr(cli, "ScanContext", no_login)
    assert run_scan(tmp_path) == 1
    assert "Could not sign in to AWS" in capsys.readouterr().out


def test_missing_region(aws, tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    assert cli.main(["scan", "--out", str(tmp_path)]) == 1
    assert "No region set" in capsys.readouterr().out


def test_unknown_profile(aws, tmp_path, capsys):
    assert run_scan(tmp_path, "--profile", "nope") == 1
    assert "Could not sign in" in capsys.readouterr().out


def test_bad_decisions_file(aws, tmp_path, capsys):
    assert run_scan(tmp_path, "--decisions", "nope.yaml") == 1
    assert "was not found" in capsys.readouterr().out
