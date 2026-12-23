# compliance-scanner

Scans an AWS account with read-only checks and maps the results to NIST 800-53, SOC 2 and NYDFS 500.

This is being built one milestone at a time, so not everything is here yet.

## Set up

```
python -m venv venv
venv\Scripts\python -m pip install -r requirements-dev.txt
venv\Scripts\python -m pytest
```

On Mac or Linux use `venv/bin/python` instead of `venv\Scripts\python`.
