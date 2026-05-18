# Changelog

All notable changes to this project will be documented in this file.

## [1.0.0] - 2026-05-18

### Added
- Initial release
- Terraform (`.tf`) parser — supports `aws_iam_policy_document`, `aws_iam_role`, `aws_iam_policy`, `aws_iam_role_policy`, `aws_iam_user_policy`, `aws_iam_group_policy`
- CloudFormation (`.json`, `.yaml`, `.yml`) parser — supports `AWS::IAM::Policy`, `AWS::IAM::ManagedPolicy`, `AWS::IAM::Role`, `AWS::IAM::User`, `AWS::IAM::Group`
- 28 single HIGH-risk permission rules
- 13 MEDIUM-risk single-permission rules
- 14 multi-permission HIGH-risk combination rules (e.g. `iam:PassRole` + `lambda:CreateFunction`)
- MITRE ATT&CK technique links on all findings
- `iam:PassRole` condition-aware risk downgrade (scoped PassRole = MEDIUM, unscoped = HIGH)
- Wildcard permission detection (`iam:*`, `s3:*`, etc.)
- PR comment posted/updated on each scan (no duplicate comments)
- Configurable severity threshold (`HIGH` or `MEDIUM`) to fail the check
- `fail-on-findings` input for report-only mode (set to `false` to never block the PR)
- Docker-based action — no setup required in consumer workflows
