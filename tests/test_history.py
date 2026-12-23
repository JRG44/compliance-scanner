from types import SimpleNamespace

from scanner.history import History


def risk(check_id, score):
    return SimpleNamespace(check_id=check_id, score=score, first_seen="2026-12-01", status="Open")


def test_last_risks_come_from_the_newest_run_of_the_same_account_and_region(tmp_path):
    history = History(tmp_path / "history.db")
    assert history.last_risks("111", "us-east-2") == {}

    history.save("20261201", "111", "us-east-2", "hash1", [risk("a", 9)])
    history.save("20261202", "111", "us-east-2", "hash2", [risk("a", 6)])
    history.save("20261203", "111", "us-west-2", "hash3", [risk("a", 25)])
    history.save("20261204", "222", "us-east-2", "hash4", [risk("a", 25)])

    assert history.last_risks("111", "us-east-2")["a"]["score"] == 6
    assert history.manifest_hash("20261202") == "hash2"
    assert history.manifest_hash("nope") is None
