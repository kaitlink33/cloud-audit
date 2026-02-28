# 🛡️ Cloud Security Audit Tool

A Python-based security audit tool for **AWS** and **CrowdStrike Falcon** environments. Designed for security analysts to quickly identify misconfigurations, coverage gaps, and policy violations — with output as both JSON and a styled HTML report.

---

## Features

### AWS Checks
| Check | What It Finds |
|---|---|
| **IAM** | Wildcard action policies, direct AdministratorAccess, access keys older than 90 days |
| **S3** | Public access block gaps, missing encryption, versioning disabled |
| **EC2** | IMDSv1 enabled (SSRF risk), publicly exposed instances |
| **CloudTrail** | Logging disabled, no multi-region trail, log file validation off |
| **Security Groups** | SSH/RDP/DB ports open to 0.0.0.0/0, allow-all rules |
| **MFA** | Console users without MFA enabled |

### CrowdStrike Checks
| Check | What It Finds |
|---|---|
| **Sensor Coverage** | Hosts not seen in 7+ days |
| **Prevention Policies** | Disabled policies, missing critical settings |
| **Stale Hosts** | Hosts not checking in for 30+ days |
| **Unresolved Detections** | Open `new` / `in_progress` detections |
| **Reduced Functionality Mode** | Hosts with degraded sensor capability |

---

## Prerequisites

- Python 3.9+
- AWS CLI configured (`aws configure`) with appropriate read permissions
- CrowdStrike API credentials with scopes: `Hosts: Read`, `Detections: Read`, `Prevention Policies: Read`

---

## Installation

```bash
git clone https://github.com/yourusername/cloud-audit-tool.git
cd cloud-audit-tool
pip install -r requirements.txt
```

---

## Configuration

### AWS
Uses your existing AWS CLI profile. Configure with:
```bash
aws configure --profile my-profile
```

### CrowdStrike
Set credentials as environment variables:
```bash
export CROWDSTRIKE_CLIENT_ID="your_client_id"
export CROWDSTRIKE_CLIENT_SECRET="your_client_secret"
```

Or add them to a `.env` file (never commit this).

---

## Usage

```bash
# Run all checks (AWS + CrowdStrike)
python src/audit.py --all

# AWS only, specific profile and region
python src/audit.py --aws --profile my-profile --region us-west-2

# Specific AWS checks only
python src/audit.py --aws --checks iam s3 cloudtrail

# CrowdStrike only
python src/audit.py --crowdstrike

# Choose output format
python src/audit.py --all --output html

# Verbose mode
python src/audit.py --all --verbose
```

### Exit Codes
| Code | Meaning |
|---|---|
| `0` | All checks passed or only LOW/MEDIUM findings |
| `2` | CRITICAL or HIGH findings detected |

This makes it easy to integrate into CI/CD pipelines.

---

## Output

Reports are saved to the `reports/` directory:

- `audit_report_YYYYMMDD_HHMMSS.json` — Machine-readable findings
- `audit_report_YYYYMMDD_HHMMSS.html` — Visual dashboard

### HTML Report Preview
The HTML report includes:
- Severity summary cards (Critical / High / Medium / Low)
- Sortable findings table with descriptions and remediation guidance
- Dark-themed, professional layout

---

## CI/CD Integration

Example GitHub Actions step:
```yaml
- name: Run Cloud Security Audit
  run: python src/audit.py --aws --output json
  env:
    AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}
    AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
    CROWDSTRIKE_CLIENT_ID: ${{ secrets.CS_CLIENT_ID }}
    CROWDSTRIKE_CLIENT_SECRET: ${{ secrets.CS_CLIENT_SECRET }}
```

---

## Project Structure

```
cloud-audit-tool/
├── src/
│   ├── audit.py                # Main entry point / CLI
│   ├── aws_auditor.py          # AWS security checks
│   ├── crowdstrike_auditor.py  # CrowdStrike Falcon checks
│   └── report_generator.py     # JSON + HTML report output
├── config/
│   └── config.example.yaml     # Example configuration
├── reports/                    # Generated reports (gitignored)
├── requirements.txt
└── README.md
```

---

## Security Notes

- **Never commit credentials.** Use environment variables or a secrets manager.
- The tool only requires **read-only** IAM permissions.
- Add `reports/` and `*.log` to your `.gitignore`.

---

## Recommended IAM Policy (Least Privilege)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:ListUsers",
        "iam:ListUserPolicies",
        "iam:GetUserPolicy",
        "iam:ListAttachedUserPolicies",
        "iam:ListAccessKeys",
        "iam:ListMFADevices",
        "iam:GetLoginProfile",
        "s3:ListAllMyBuckets",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketEncryption",
        "s3:GetBucketVersioning",
        "ec2:DescribeInstances",
        "ec2:DescribeSecurityGroups",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus"
      ],
      "Resource": "*"
    }
  ]
}
```

---

## License

MIT — free to use, modify, and share.
