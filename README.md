# cloud-security-assessment — CIS-style checks for an AWS account

![tests](https://github.com/Ronyslino/cloud-security-assessment/actions/workflows/tests.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.11%2B-blue) ![license](https://img.shields.io/badge/license-MIT-green)

A **Cloud Security Assessment** service in miniature. A read-only collector exports the security-relevant configuration
of an AWS account to JSON; the assessment engine runs **23 checks inspired by the CIS AWS Foundations Benchmark**
across IAM, S3, EC2, RDS, logging and KMS, and the dashboard shows a weighted compliance score, failures by service
and the exact resources to fix. Analysis is **offline**: credentials never touch the web app.

![Insecure account](docs/screenshots/insecure-account.png)

## Features

- **23 checks**: root MFA and keys, console MFA, key rotation, unused credentials, admin `*:*` policies, password policy,
  public S3 buckets, Block Public Access, encryption, versioning, security groups open to the internet, IMDSv2, EBS
  encryption, public / unencrypted RDS, backup retention, CloudTrail, log validation, GuardDuty, AWS Config, KMS rotation.
- **Weighted score** (critical 10 · high 5 · medium 2 · low 1) and pass rate per service.
- **Before / after** view to show the effect of hardening.
- **Read-only collector** (`collect_aws.py`) for a real account, using the AWS managed `SecurityAudit` policy.
- Upload any export in the web UI, or use the CLI.

## Architecture

```mermaid
flowchart LR
  AWS[(AWS account)] -- read-only<br/>SecurityAudit --> C[collect_aws.py]
  C --> J[account.json]
  S[samples/*.json] --> E
  J --> E[23 CIS-style checks]
  E --> D[Dashboard · score · per service]
  E --> CLI[CLI report]
```

## Quick start

```bash
git clone https://github.com/Ronyslino/cloud-security-assessment.git
cd cloud-security-assessment
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python app.py                                   # http://127.0.0.1:5000
python -m cloudsec samples/insecure-account.json
pytest -q
```

Assess your own account (read-only):

```bash
pip install boto3
aws configure            # a user/role with the SecurityAudit managed policy
python collect_aws.py > my-account.json
python -m cloudsec my-account.json     # or upload it in the web UI
```

## Try it

1. Open the dashboard: the **insecure** sample scores 9/100.
2. Read the failed checks; each lists the affected users, buckets, security groups or databases.
3. Switch to **hardened-account**: 23/23 checks pass.
4. Open **Before / after** to compare the two side by side.
5. Upload your own export with **Upload export**.

## Expected results

| Account | Score | Passed | Failed (critical / high / medium / low) |
|---|---|---|---|
| `insecure-account` | 9 / 100 | 5 / 23 | 6 / 7 / 4 / 1 |
| `hardened-account` | 100 / 100 | 23 / 23 | — |

Key findings in the insecure sample: root without MFA and with an access key, `ci-deploy` with AdministratorAccess
and a 410-day-old key, a public bucket with personal data and no encryption, SSH and PostgreSQL open to `0.0.0.0/0`,
a security group allowing all traffic, and a publicly accessible, unencrypted production database.

## Screenshots

| Hardened account | Before / after |
|---|---|
| ![Hardened](docs/screenshots/hardened-account.png) | ![Compare](docs/screenshots/compare.png) |

## Project structure

```
cloudsec/checks.py   the 23 checks (one decorated function each)
cloudsec/core.py     scoring and aggregation
collect_aws.py       read-only exporter for a real AWS account (boto3)
samples/             two fictional accounts: insecure and hardened
app.py               Flask dashboard
```

## Limitations

- Check references follow the CIS AWS Foundations Benchmark topics but this is not an official or certified CIS tool.
- One region and a subset of services; multi-account and Azure/GCP are natural extensions.
- The collector was written against the documented boto3 APIs; review its output before relying on it.

## Author

**Ronys Lino Madeira** — AI & cybersecurity engineer, founder of [TOVSEC](https://tovsec.com). MIT licence.
