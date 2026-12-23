def safe_cell(value):
    """Stop Excel from running a cell as a formula if the text starts with a character like =."""
    text = str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@")) else text
