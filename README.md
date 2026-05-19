# IAM Risk Scanner

[![IAM Risk Scan](https://github.com/mkkltech/iam-risk-scanner/actions/workflows/iam-scan.yml/badge.svg)](https://github.com/mkkltech/iam-risk-scanner/actions/workflows/iam-scan.yml)

A GitHub Action that scans Terraform and CloudFormation IaC files on pull requests for IAM permission changes and privilege escalation risks. It diffs IAM statements between the base and head branches, checks them against known escalation rules, and posts a detailed markdown report as a PR comment.

## Features

- Detects **40+ high-risk IAM permissions** (single and combo escalation paths)
- Sources rules from **Rhino Security Labs** research and maps findings to **MITRE ATT&CK** technique IDs
- Shows **file path** for each finding so reviewers know exactly where the risk lives
- Distinguishes **newly added** permissions from **pre-existing** ones
- Supports **Terraform** (`.tf`) and **CloudFormation** (`.json`, `.yaml`, `.yml`)
- Posts or **updates** a single PR comment — no comment spam on re-runs
- Fails the check based on a configurable **severity threshold**

## Example PR Comment

| Risk | Permission | File | Description |
|---|---|---|---|
| 🔴 HIGH | 🆕 `iam:passrole + lambda:createfunction` | `infra/main.tf` | ⚡ Creating a Lambda function with iam:PassRole allows execution with a privileged role. *(via Rhino Security Labs)* · *MITRE T1548* |
| 🔴 HIGH | *(pre-existing)* `iam:CreatePolicyVersion` | `infra/main.tf` | Allows creating a new policy version with potentially admin-level permissions. *(via Rhino Security Labs)* · *MITRE T1484* |
| 🔴 HIGH | 🆕 `iam:CreateUser` | `cfn/template.yaml` | Allows creating a new IAM user which can then be granted elevated permissions. · *MITRE T1136.003* |

## Usage

Add this to your repository at `.github/workflows/iam-scan.yml`:

```yaml
name: IAM Risk Scan

on:
  pull_request:
    paths:
      - "**.tf"
      - "**.yaml"
      - "**.yml"
      - "**.json"

jobs:
  iam-scan:
    runs-on: ubuntu-latest
    permissions:
      pull-requests: write
      contents: read
    steps:
      - uses: actions/checkout@v4

      - uses: mkkltech/iam-risk-scanner@v1
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
          severity-threshold: HIGH
          # fail-on-findings: false  # uncomment for report-only mode
```

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `github-token` | Yes | — | GitHub token for posting PR comments. Use `${{ secrets.GITHUB_TOKEN }}` |
| `severity-threshold` | No | `HIGH` | Fail the check at this level. `HIGH` fails only on HIGH findings; `MEDIUM` fails on MEDIUM or HIGH |
| `fail-on-findings` | No | `true` | Set to `false` for report-only mode — posts the PR comment but never fails the check |
| `pr-number` | No | auto-detected | PR number. Auto-detected from `GITHUB_REF` in most cases |

## Supported IaC Formats

| Format | Extensions | Resource Types |
|---|---|---|
| Terraform | `.tf` | `aws_iam_policy_document`, `aws_iam_role`, `aws_iam_policy`, `aws_iam_role_policy`, `aws_iam_user_policy`, `aws_iam_group_policy` |
| CloudFormation | `.json`, `.yaml`, `.yml` | `AWS::IAM::Policy`, `AWS::IAM::ManagedPolicy`, `AWS::IAM::Role`, `AWS::IAM::User`, `AWS::IAM::Group` |

## Escalation Rules

Rules are sourced from:
- **[Rhino Security Labs](https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/)** — Spencer Gietzen's research on AWS privilege escalation methods (single permissions + 13 PassRole-based combos)
- **AWS documentation** — `sts:AssumeRoot`, wildcard permissions

Each finding includes a **MITRE ATT&CK** technique link:

| Technique | ID | Permissions |
|---|---|---|
| Abuse Elevation Control Mechanism | T1548 | `iam:PassRole` + all PassRole combos |
| Domain/Tenant Policy Modification | T1484 | `iam:CreatePolicyVersion`, `iam:Attach*Policy`, `iam:Put*Policy` |
| Additional Cloud Credentials | T1098.001 | `iam:CreateAccessKey`, `iam:UpdateAccessKey` |
| Valid Accounts: Cloud Accounts | T1078.004 | `sts:AssumeRole`, `iam:CreateLoginProfile`, `iam:UpdateLoginProfile` |
| Create Cloud Account | T1136.003 | `iam:CreateUser`, `iam:CreateRole` |
| Account Manipulation | T1098 | `iam:AddUserToGroup` |

## Known Limitations

- Does not evaluate resource scope — a permission scoped to `*` and one scoped to a specific ARN are treated identically
- Does not resolve Terraform variable references (e.g. `policy = var.policy_doc`) — these are silently skipped
- Does not evaluate `Deny` statements — an `Allow` with a corresponding `Deny` may still be flagged
- GitHub Enterprise Server is not supported (uses `api.github.com` only)
- Kubernetes scanning is not yet implemented

## Local Development

Install dependencies:

```bash
pip install -r requirements.txt
```

Run the scanner (requires GitHub Actions environment variables):

```bash
PYTHONPATH=src python src/main.py
```

Test parsers directly against fixture files:

```bash
python -c "from parsers.terraform import extract_iam_statements; print(extract_iam_statements('test/fixtures/terraform/main.tf'))"
python -c "from parsers.cloudformation import extract_iam_statements; print(extract_iam_statements('test/fixtures/cloudformation/template.yaml'))"
```
