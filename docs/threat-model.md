# Threat model

A compliance scanner reads sensitive settings, so it has to be safe itself. This uses STRIDE, which is six types of threats.

| Type | What could go wrong | What the tool does about it | What is left |
|---|---|---|---|
| Spoofing | Someone steals the login the scanner uses | No access keys in the code. The guide uses `aws login` and a role session that expires after an hour | Someone on your computer while you are signed in could use the session |
| Tampering | Someone edits the evidence after the scan to hide a failure | Every file has a SHA-256 hash in a manifest, and the hash of the manifest is kept in `history.db`. `python -m scanner verify` checks both | Someone who can edit the evidence, the manifest and `history.db` can fake all three. For a real audit, keep a copy of the manifest hash somewhere else |
| Repudiation | Nobody can tell when evidence was collected | Each file has the API call and the UTC time | The time comes from your computer clock |
| Information disclosure | A report with account IDs and names gets shared | `output/` is in `.gitignore`. `--redact` hides account IDs and names in the reports. Full key IDs and subscriber emails are never saved | The raw evidence is not redacted, because that would break the hashes. Do not share the evidence folder |
| Denial of service | The scan slows down or breaks the account | It only makes a small number of read calls | A very large account could hit API limits, which shows up as an ERROR |
| Elevation of privilege | A bug in the scanner changes something | The role only allows 24 read actions. A test fails if the code and the role do not match | The role can read settings for the whole account |

## Choices that matter most

- **An error is never a pass.** If AWS refuses a call, the check shows as ERROR and the control shows as not tested.
- **An error never closes a risk.** A risk only closes when the check runs and passes.
- **Reports are safe to open.** Names from AWS are escaped in the HTML, and text that looks like a formula is turned off in the spreadsheets.
