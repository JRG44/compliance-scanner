from pathlib import Path

import yaml

MAPPING_FOLDER = Path(__file__).parent / "mapping"

REQUIRED_FIELDS = ["id", "title", "problem", "service", "cis", "likelihood", "impact", "risk", "fix", "effort", "why"]


class CatalogError(Exception):
    pass


def load_frameworks(path=MAPPING_FOLDER / "frameworks.yaml"):
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def load_catalog(frameworks, path=MAPPING_FOLDER / "controls.yaml"):
    """Load the checks as {check_id: entry} and stop if anything in the file looks wrong."""
    entries = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    catalog = {}
    for entry in entries:
        check_id = entry.get("id", "(no id)")
        for field in REQUIRED_FIELDS:
            if not entry.get(field):
                raise CatalogError(f"{check_id}: {field} is missing")
        if check_id in catalog:
            raise CatalogError(f"{check_id} is listed twice")

        for field in ["likelihood", "impact"]:
            if entry[field] not in range(1, 6):
                raise CatalogError(f"{check_id}: {field} has to be from 1 to 5")

        for framework, info in frameworks.items():
            mapped = entry.get(framework)
            if not mapped:
                raise CatalogError(f"{check_id}: no {framework} control is mapped")
            for control_id in mapped:
                control = info["controls"].get(control_id)
                if control is None:
                    raise CatalogError(f"{check_id}: {control_id} is not in {framework}, check for a typo")
                if control.get("automatable") is False:
                    raise CatalogError(f"{check_id}: {control_id} is marked as not automatable")
        catalog[check_id] = entry
    return catalog
