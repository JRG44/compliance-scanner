import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


def sha256_of(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class EvidenceStore:
    """Saves raw AWS responses as JSON files and hashes each one."""

    def __init__(self, folder):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.items = []

    def save(self, api_call, response):
        # ResponseMetadata is request IDs and headers, it says nothing about the setting
        if isinstance(response, dict):
            response = {k: v for k, v in response.items() if k != "ResponseMetadata"}

        evidence_id = f"E{len(self.items) + 1:03d}"
        collected_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        record = {
            "evidence_id": evidence_id,
            "api_call": api_call,
            "collected_at": collected_at,
            "response": response,
        }
        filename = f"{evidence_id}_{api_call.replace(':', '_')}.json"
        path = self.folder / filename
        # default=str turns dates into text, newline keeps the hash the same on Windows
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(record, f, indent=2, default=str)

        self.items.append({
            "evidence_id": evidence_id,
            "api_call": api_call,
            "collected_at": collected_at,
            "file": filename,
            "sha256": sha256_of(path),
        })
        return evidence_id

    def write_manifest(self):
        """List every evidence file with its hash. Returns the hash of the manifest itself."""
        path = self.folder / "manifest.json"
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(self.items, f, indent=2)
        return sha256_of(path)


def verify_evidence(folder, expected_manifest_hash=None):
    """Re-hash the evidence and return a list of problems. An empty list means it all matches."""
    folder = Path(folder)
    manifest = folder / "manifest.json"
    if not manifest.exists():
        return ["manifest.json is missing"]

    problems = []
    if expected_manifest_hash and sha256_of(manifest) != expected_manifest_hash:
        problems.append("manifest.json was changed after the scan")

    items = json.loads(manifest.read_text(encoding="utf-8"))
    for item in items:
        path = folder / item["file"]
        if not path.exists():
            problems.append(f"{item['file']} is missing")
        elif sha256_of(path) != item["sha256"]:
            problems.append(f"{item['file']} was changed after the scan")

    known = {item["file"] for item in items} | {"manifest.json"}
    for path in sorted(folder.iterdir()):
        if path.name not in known:
            problems.append(f"{path.name} is not in the manifest")
    return problems
