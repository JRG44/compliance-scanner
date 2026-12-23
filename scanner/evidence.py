import json
from datetime import datetime, timezone
from pathlib import Path


class EvidenceStore:
    """Saves raw AWS responses as JSON files."""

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

        self.items.append({"evidence_id": evidence_id, "file": filename})
        return evidence_id
