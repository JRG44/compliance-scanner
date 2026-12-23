import copy

import pytest
import yaml

from scanner.catalog import MAPPING_FOLDER, CatalogError, load_catalog, load_frameworks


@pytest.fixture
def entries():
    return yaml.safe_load((MAPPING_FOLDER / "controls.yaml").read_text(encoding="utf-8"))


def load(entries, tmp_path):
    path = tmp_path / "controls.yaml"
    path.write_text(yaml.safe_dump(entries), encoding="utf-8")
    return load_catalog(load_frameworks(), path)


def test_real_catalog_loads():
    catalog = load_catalog(load_frameworks())
    assert len(catalog) == 15
    assert catalog["iam-root-mfa"]["nydfs_500"] == ["500.12"]


def test_every_automatable_control_has_a_check():
    frameworks = load_frameworks()
    catalog = load_catalog(frameworks)
    for name, framework in frameworks.items():
        mapped = {control for entry in catalog.values() for control in entry[name]}
        expected = {c for c, info in framework["controls"].items() if info.get("automatable", True)}
        assert mapped == expected


@pytest.mark.parametrize("field, value, message", [
    ("nist_800_53", ["IA-22(1)"], "typo"),
    ("soc2", ["CC7.4"], "not automatable"),
    ("nydfs_500", [], "no nydfs_500 control"),
    ("impact", 6, "from 1 to 5"),
    ("why", "", "why is missing"),
])
def test_mistakes_are_caught(entries, tmp_path, field, value, message):
    entries[0][field] = value
    with pytest.raises(CatalogError, match=message):
        load(entries, tmp_path)


def test_duplicate_check_is_caught(entries, tmp_path):
    entries.append(copy.deepcopy(entries[0]))
    with pytest.raises(CatalogError, match="listed twice"):
        load(entries, tmp_path)
