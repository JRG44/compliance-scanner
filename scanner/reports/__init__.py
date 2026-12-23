FRAMEWORK_LABELS = {"nist_800_53": "NIST 800-53", "soc2": "SOC 2", "nydfs_500": "NYDFS 500"}


def safe_cell(value):
    """Stop Excel from running a cell as a formula if the text starts with a character like =."""
    text = str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@")) else text


def controls_text(controls):
    return "; ".join(f"{FRAMEWORK_LABELS.get(name, name)}: {', '.join(ids)}" for name, ids in controls.items())
