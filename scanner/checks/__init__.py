from scanner.checks import iam

# check ID -> function
ALL_CHECKS = {
    "iam-root-mfa": iam.check_root_mfa,
}
