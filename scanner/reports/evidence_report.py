from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from scanner.models import ERROR, FAIL, MANUAL, NA, PASS

TEMPLATES = Path(__file__).parent / "templates"
NOT_AUTOMATABLE = "Not automatable"
NOT_TESTED = "Not tested"


def control_status(findings):
    """One failure fails the control. A check that could not run is never counted as a pass."""
    statuses = {f.status for f in findings}
    if FAIL in statuses:
        return FAIL
    if not statuses or ERROR in statuses or MANUAL in statuses:
        return NOT_TESTED
    if PASS in statuses:
        return PASS
    return NA


def build_controls(findings, catalog, frameworks):
    """Group the findings by framework and control for the template."""
    result = []
    for key, framework in frameworks.items():
        controls = []
        for control_id, control in framework["controls"].items():
            check_ids = [check_id for check_id, entry in catalog.items() if control_id in entry[key]]
            matched = [f for f in findings if f.check_id in check_ids]
            if control.get("automatable") is False:
                status = NOT_AUTOMATABLE
            else:
                status = control_status(matched)
            controls.append({
                "id": control_id,
                "anchor": f"{key}-{control_id}",
                "title": control["title"],
                "requires": control["requires"],
                "status": status,
                "checks": [catalog[check_id] for check_id in check_ids],
                "findings": matched,
            })

        counts = {status: 0 for status in (PASS, FAIL, NOT_TESTED, NA, NOT_AUTOMATABLE)}
        for control in controls:
            counts[control["status"]] += 1
        tested = counts[PASS] + counts[FAIL]
        result.append({
            "name": framework["name"],
            "controls": controls,
            "counts": counts,
            "tested": tested,
            "pass_rate": f"{counts[PASS] / tested:.0%}" if tested else "n/a",
        })
    return result


def write_evidence_report(path, findings, risks, catalog, frameworks, evidence_items, scan):
    environment = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=True, trim_blocks=True, lstrip_blocks=True)
    template = environment.get_template("evidence_report.html")
    html = template.render(
        scan=scan,
        frameworks=build_controls(findings, catalog, frameworks),
        not_tested=[f for f in findings if f.status in (ERROR, MANUAL)],
        risks=[r for r in risks if r.status != "Closed"],
        closed=[r for r in risks if r.status == "Closed"],
        evidence_items=evidence_items,
    )
    Path(path).write_text(html, encoding="utf-8")
