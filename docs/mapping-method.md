# How the control mapping was made

A mapping is a judgment call. This page writes down the reasoning so someone can disagree with it.

## Rules I followed

1. A check is only mapped to a control if it tests a real part of what the control asks for.
2. Fewer mappings are better. Most AWS settings touch ten controls in some way, but only the closest one or two are listed.
3. A pass never means the control is met. It means one technical piece of it looked right.
4. Controls that need documents or interviews are listed as not automatable instead of being left out.

## Where the numbers come from

| Framework | Source |
|---|---|
| CIS AWS Foundations Benchmark v5.0.0 | [AWS Security Hub CIS page](https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html). 1.15 and 4.3 are not automated there, so those two come from [Tenable's v5.0.0 audit list](https://www.tenable.com/audits/CIS_Amazon_Web_Services_Foundations_v5.0.0_L1). |
| NIST SP 800-53 Rev. 5 | The related requirements on each [Security Hub control page](https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html), then narrowed down to the closest control. |
| SOC 2 | The 2017 Trust Services Criteria. The full text needs an AICPA login, so these were checked against public summaries. |
| NYDFS Part 500 | The amended regulation text ([500.7](https://www.law.cornell.edu/regulations/new-york/23-NYCRR-500.7), [500.12](https://www.law.cornell.edu/regulations/new-york/23-NYCRR-500.12)) and the [AWS Config NYDFS pack](https://docs.aws.amazon.com/config/latest/developerguide/operational-best-practices-for-us_nydfs.html). |

Checked in December 2026.

**Why v5.0.0?** CIS has newer versions out, and v7.0.0 came out in 2026 with different numbers. Version 5.0.0 is the newest
one that AWS Security Hub supports, so results from this tool can be compared with what AWS says.

## The 15 checks

| Check | CIS | NIST 800-53 | SOC 2 | NYDFS 500 |
|---|---|---|---|---|
| Root user has MFA | 1.4 | IA-2(1) | CC6.1 | 500.12 |
| Root user has no access keys | 1.3 | AC-6 | CC6.1 | 500.7 |
| Password policy asks for 14+ characters | 1.7 | IA-5(1) | CC6.1 | 500.7 |
| Every console user has MFA | 1.9 | IA-2(1), IA-2(2) | CC6.1 | 500.12 |
| Access keys rotated within 90 days | 1.13 | IA-5 | CC6.1 | 500.7 |
| Credentials unused for 45 days are off | 1.11 | AC-2(3) | CC6.2 | 500.7 |
| No attached custom policy grants full admin | 1.15 | AC-6 | CC6.3 | 500.7 |
| S3 Block Public Access is on | 2.1.4 | AC-3, SC-7 | CC6.6 | 500.7 |
| S3 buckets deny requests without TLS | 2.1.1 | SC-8 | CC6.7 | 500.15 |
| Multi-region CloudTrail | 3.1 | AU-2, AU-12 | CC7.2 | 500.6 |
| CloudTrail log validation | 3.2 | AU-9 | CC7.2 | 500.6 |
| AWS Config is recording | 3.3 | CM-8 | CC7.1 | 500.13 |
| Root activity alarm | 4.3 | AU-6, SI-4 | CC7.2 | 500.14 |
| EBS encryption by default | 5.1.1 | SC-28 | CC6.1 | 500.15 |
| SSH and RDP not open to the internet | 5.3, 5.4 | SC-7, AC-17 | CC6.6 | 500.7 |

## Mappings someone could argue with

- **Key rotation to IA-5.** AWS maps this to AC-2(1) and AC-2(3), which are about managing accounts. IA-5 is about managing
  the credential itself, and it asks for authenticators to be changed on a schedule, so it fits better. IA-5(1) does not
  fit because it is only about passwords.
- **Password length to IA-5(1).** Security Hub does not list an 800-53 control for this one. It lists NIST 800-171 3.5.7,
  which is also about password strength.
- **Open SSH and RDP to AC-17.** AWS maps this to SC-7 and others, but not AC-17. I added it because SSH and RDP are remote access.
- **Open SSH and RDP to 500.7.** The 2023 amendment added a part about turning off or securing protocols that allow remote
  control of devices. The older version of 500.7 did not have it.
- **Log validation to CC7.2.** AWS puts this under PI1.5, processing integrity. Many SOC 2 reports only include the security
  category, so CC7.2 is used here. Monitoring only works if the logs can be trusted.
- **AWS Config to 500.13.** Config lists AWS resources, but the rule also wants things like the owner and the support end
  date, and it covers systems outside AWS. This is partial support at best.
- **500.15 only applies to nonpublic information.** The tool does not know what is in a bucket or on a disk, so it checks all of them.

## How this compares to the AWS packs

AWS Config has its own [SOC 2 pack](https://docs.aws.amazon.com/config/latest/developerguide/managed-cpack-soc-2-2023.html)
and NYDFS pack, so mapping alone is not new. The differences are:

- The AWS NYDFS pack quotes the 500.07 text from before the November 2023 amendment. This tool maps to the amended version.
- AWS tells you which rules fail. This tool also turns failures into a scored risk register, a POA&M and hashed evidence.
- The packs need AWS Config to be recording, which costs money for each item. This tool only makes read calls.

## Known limits

- One account and one region per scan. IAM and S3 are global, so those are covered fully.
- Full admin only looks at customer managed policies that are attached. It skips inline policies and AWS managed
  policies such as AdministratorAccess, the same as Security Hub IAM.1.
- CIS talks about remote admin ports in general. This tool checks the two main ones, 22 (SSH) and 3389 (RDP).
- The TLS check only accepts a deny on `aws:SecureTransport`. A policy that uses `s3:TlsVersion` instead will show as a fail.
