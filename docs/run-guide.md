# Run guide

The commands are for PowerShell on Windows. On Mac or Linux use `venv/bin/python` wherever it says `venv\Scripts\python`.

## 1. Set up

You need [Python 3.12 or newer](https://www.python.org/downloads/) and [Git](https://git-scm.com/downloads).

```powershell
git clone https://github.com/JRG44/compliance-scanner.git
cd compliance-scanner
python -m venv venv
venv\Scripts\python -m pip install -r requirements-dev.txt
```

## 2. Try it without AWS

```powershell
venv\Scripts\python demo.py
```

This uses a fake AWS account in memory. It scans, fixes a few things and scans again. Open the newest folder in
`output\demo` and look at `evidence_report.html` and `risk_register.xlsx`.

## 3. Make the read-only role

This is the only step that changes your AWS account. It creates one IAM role, which is free.

1. Open the AWS console and set the region to **us-east-2** (Ohio).
2. Go to **CloudFormation**, then **Create stack** with new resources.
3. Choose **Upload a template file** and pick `iam/scanner-role.yaml` from this repo.
4. Name the stack `compliance-scanner` and click through to the end.
5. Tick the box that says CloudFormation might create IAM resources with custom names, then submit.
6. When it is done, open the **Outputs** tab and copy the **RoleArn**.

## 4. Sign in from your computer

Install the [AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html), version 2.32 or newer. Then:

```powershell
aws login --profile scanner-login --region us-east-2
```

A browser opens and you sign in like normal. No access keys are created. If your account uses IAM Identity Center and
`aws login` does not work for you, run `aws configure sso` and name the profile `scanner-login` instead.

Now open the config file:

```powershell
notepad $HOME\.aws\config
```

Add this at the bottom, with your own RoleArn:

```ini
[profile scanner]
role_arn = PASTE_THE_ROLE_ARN_HERE
source_profile = scanner-login
region = us-east-2
```

Now the `scanner` profile signs in as you, then switches to the read-only role.

## 5. Scan

```powershell
venv\Scripts\python -m scanner scan --profile scanner --region us-east-2
```

Each scan gets its own folder in `output`:

| File | What it is |
|---|---|
| `evidence_report.html` | Results for each control, with links to the evidence |
| `risk_register.xlsx` | Scored risks with owner, treatment and target date |
| `poam.csv` | The plan to fix each open risk |
| `findings.csv`, `findings.json` | Every single result |
| `evidence/` | What AWS answered, with a hash for each file |

Check that the evidence was not changed:

```powershell
venv\Scripts\python -m scanner verify output\THE_RUN_FOLDER
```

## 6. Decide what to do about each risk

```powershell
copy risk_decisions.example.yaml risk_decisions.yaml
```

Edit it with your own owners and decisions, then add `--decisions risk_decisions.yaml` to the scan command. If you fix
something and scan again, the risk shows as closed and the total score goes down.

Use `--redact` before you take screenshots. Never share the `evidence` folder, since it is not redacted.

## 7. Optional: the lab

The `lab` folder has a [Terraform](https://developer.hashicorp.com/terraform/install) file that plants four mistakes on
purpose. Only use it in a personal test account. It needs your normal sign in, because the scanner role can not create anything.

```powershell
cd lab
terraform init
$env:AWS_PROFILE = "scanner-login"
terraform apply
```

Scan from the main folder, run `terraform apply -var fixed=true`, and scan again to see the risks close.
When you are done, run `terraform destroy`. Destroy also turns off EBS encryption by default in the region, so turn it
back on after if you want it.

If Terraform says it can not find credentials, your version may not support `aws login` yet. Add this to the config file
and use `lab` as the profile instead:

```ini
[profile lab]
credential_process = aws configure export-credentials --profile scanner-login --format process
region = us-east-2
```

The lab should cost close to nothing, but set a budget alert or spend limit first. AWS Config is not part of the lab
because it charges for each recorded item.

## 8. Optional: turn on logging and the root alarm

If the scan says there is no CloudTrail or root alarm, `monitoring/root-alarm.yaml` sets up both. It needs your normal
sign in, because the scanner role can not create anything.

```powershell
aws cloudformation deploy --stack-name compliance-monitoring --template-file monitoring/root-alarm.yaml --parameter-overrides AlertEmail=YOU@EXAMPLE.COM --capabilities CAPABILITY_IAM --profile scanner-login --region us-east-2
```

AWS sends an email with a confirm link. The check keeps failing until you click it. Log storage and the alarm can cost a
little. If you delete the stack, the log bucket stays, so empty and delete it yourself if you do not want the logs.

## 9. Clean up

Delete the `compliance-scanner` stack in CloudFormation, then run `aws logout --profile scanner-login`.

## If something goes wrong

| Message | What to do |
|---|---|
| Could not sign in to AWS | Run the `aws login` command again. A session lasts 12 hours at most |
| AccessDenied when calling AssumeRole | You may be signed in as the root user, which can not switch to a role. Sign in as an admin user. If your own user is not allowed to use the role, scan with `--profile scanner-login` instead. The scanner still only makes read calls |
| A check says ERROR | AWS refused that call or it could not be reached. It counts as not tested, not as a pass |
| No region set | Add `--region us-east-2` |
| Everything about users says N/A | Normal if you sign in through Identity Center, since you have no IAM users |
