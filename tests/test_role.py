from pathlib import Path

import yaml

ROLE_FILE = Path(__file__).parent.parent / "iam" / "scanner-role.yaml"


def role_actions():
    template = yaml.safe_load(ROLE_FILE.read_text(encoding="utf-8"))
    policy = template["Resources"]["ScannerRole"]["Properties"]["Policies"][0]["PolicyDocument"]
    assert [s["Effect"] for s in policy["Statement"]] == ["Allow"]
    return policy["Statement"][0]["Action"]


def test_role_can_only_read():
    for action in role_actions():
        name = action.split(":")[1]
        assert name.startswith(("Get", "List", "Describe")), f"{action} is not a read action"
        assert "*" not in action
