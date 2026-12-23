from botocore.exceptions import NoCredentialsError
from conftest import REGION

from scanner import cli


def run_scan(tmp_path, *extra):
    return cli.main(["scan", "--region", REGION, "--out", str(tmp_path / "output"), *extra])


def run_folders(tmp_path):
    return sorted(p for p in (tmp_path / "output").iterdir() if p.is_dir())


def test_scan_writes_the_results(aws, tmp_path):
    assert run_scan(tmp_path) == 0
    folder = run_folders(tmp_path)[0]
    assert {p.name for p in folder.iterdir()} == {"evidence", "findings.csv", "findings.json"}
    assert "iam-root-mfa,FAIL" in (folder / "findings.csv").read_text(encoding="utf-8")


def test_verify_finds_a_changed_file(aws, tmp_path, capsys):
    run_scan(tmp_path)
    folder = run_folders(tmp_path)[0]
    assert cli.main(["verify", str(folder)]) == 0

    changed = next((folder / "evidence").glob("E001*"))
    changed.write_text("{}")
    assert cli.main(["verify", str(folder)]) == 1
    assert "was changed after the scan" in capsys.readouterr().out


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
