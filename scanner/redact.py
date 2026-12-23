import re
from dataclasses import replace


class Redactor:
    """Hides account IDs and resource names in the reports.

    The same name always gets the same alias, so the report still makes sense.
    The raw evidence is not touched, because changing it would break the hashes.
    """

    def __init__(self):
        self.aliases = {}

    def resource(self, text):
        if text.startswith("account "):
            return "account REDACTED"
        if text.endswith(":root"):
            return "arn:aws:iam::REDACTED:root"
        if text not in self.aliases:
            self.aliases[text] = f"{self.kind(text)}-{len(self.aliases) + 1}"
        return self.aliases[text]

    def kind(self, arn):
        # arn:partition:service:region:account:type/name
        parts = arn.split(":", 5)
        if len(parts) < 6:
            return "resource"
        if parts[2] == "s3":
            return "bucket"
        return re.split("[/:]", parts[5])[0]

    def detail(self, text):
        text = re.sub(r"\b\d{12}\b", "REDACTED", text)
        return re.sub(r"ending in \w{4}", "ending in ****", text)

    def findings(self, findings):
        return [
            replace(f, account="REDACTED", resource=self.resource(f.resource), detail=self.detail(f.detail))
            for f in findings
        ]

    def risks(self, risks):
        return [replace(r, resources=[self.resource(x) for x in r.resources]) for r in risks]
