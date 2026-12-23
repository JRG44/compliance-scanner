import json
from datetime import datetime

from scanner.evidence import EvidenceStore, verify_evidence


def make_store(tmp_path):
    store = EvidenceStore(tmp_path)
    store.save("iam:GetAccountSummary", {"AccountMFAEnabled": 1, "ResponseMetadata": {"RequestId": "abc"}})
    store.save("iam:ListUsers", {"Users": [{"created": datetime(2026, 1, 1)}]})
    return store, store.write_manifest()


def test_evidence_is_saved(tmp_path):
    store, _ = make_store(tmp_path)
    record = json.loads((tmp_path / store.items[0]["file"]).read_text())
    assert record["api_call"] == "iam:GetAccountSummary"
    assert record["response"] == {"AccountMFAEnabled": 1}
    assert len(store.items[0]["sha256"]) == 64


def test_untouched_evidence_verifies(tmp_path):
    _, manifest_hash = make_store(tmp_path)
    assert verify_evidence(tmp_path, manifest_hash) == []


def test_changed_file_is_caught(tmp_path):
    store, _ = make_store(tmp_path)
    path = tmp_path / store.items[0]["file"]
    path.write_text(path.read_text().replace("1", "0"))
    assert "was changed" in verify_evidence(tmp_path)[0]


def test_missing_and_extra_files_are_caught(tmp_path):
    store, _ = make_store(tmp_path)
    (tmp_path / store.items[0]["file"]).unlink()
    (tmp_path / "extra.json").write_text("{}")
    problems = verify_evidence(tmp_path)
    assert "is missing" in problems[0]
    assert "not in the manifest" in problems[1]


def test_changed_manifest_is_caught(tmp_path):
    _, manifest_hash = make_store(tmp_path)
    (tmp_path / "manifest.json").write_text("[]")
    assert "manifest.json was changed after the scan" in verify_evidence(tmp_path, manifest_hash)


def test_missing_manifest_is_caught(tmp_path):
    assert verify_evidence(tmp_path) == ["manifest.json is missing"]
