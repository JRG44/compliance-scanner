from scanner.checks import iam, logs, monitoring, networking, storage

# check ID -> function. The IDs match the ones in mapping/controls.yaml.
ALL_CHECKS = {
    "iam-root-mfa": iam.check_root_mfa,
    "iam-root-access-keys": iam.check_root_access_keys,
    "iam-password-length": iam.check_password_policy,
    "iam-user-mfa": iam.check_user_mfa,
    "iam-key-rotation": iam.check_key_rotation,
    "iam-unused-credentials": iam.check_unused_credentials,
    "iam-no-full-admin": iam.check_admin_policies,
    "s3-block-public-access": storage.check_block_public_access,
    "s3-require-tls": storage.check_bucket_tls,
    "cloudtrail-multi-region": logs.check_cloudtrail_enabled,
    "cloudtrail-log-validation": logs.check_log_validation,
    "config-recorder": logs.check_config_recorder,
    "monitoring-root-alarm": monitoring.check_root_alarm,
    "ec2-ebs-encryption": networking.check_ebs_encryption,
    "ec2-open-admin-ports": networking.check_open_admin_ports,
}
