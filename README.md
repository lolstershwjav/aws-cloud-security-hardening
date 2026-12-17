# AWS Cloud Security Hardening Lab

**Cloud security posture · Infrastructure as code · Explainable policy checks**

An offline Terraform JSON plan auditing project that demonstrates how cloud security configuration changes can be checked, compared and documented before deployment. Includes a hardened AWS candidate template and an evidence-linked security report.

[![Cloud control regression](https://github.com/lolstershwjav/aws-cloud-security-hardening/actions/workflows/ci.yml/badge.svg)](https://github.com/lolstershwjav/aws-cloud-security-hardening/actions/workflows/ci.yml)

## Verified demo

| Controls | Baseline failures | Hardened passes | Regression tests |
|---:|---:|---:|---:|
| 16 | 16 | 16 | 12 |

No AWS resources were deployed; these are measured results on intentionally authored synthetic plan fixtures, not actual cloud account compliance.

## Architecture

```mermaid
flowchart LR
  A[Terraform-shaped baseline JSON] --> C[Python control evaluator]
  B[Hardened plan JSON] --> C
  C --> D[Pass / fail / unknown]
  D --> E[Control comparison]
  E --> F[JSON evidence and HTML dashboard]
  T[Hardened Terraform subset] -. optional reviewed plan .-> C
```

## Security objectives

| Domain | Checks |
|---|---:|
| S3 public access, versioning, encryption, ownership | 7 |
| Network ingress | 1 |
| CloudWatch retention | 1 |
| IAM policy scope | 2 |
| CloudTrail settings | 4 |
| EBS encryption | 1 |

The comparator verifies fail-to-pass changes by resource and control ID. Unknown or absent plan attributes never count as verified improvements.

## Run locally

Python 3.10+, no third-party packages or AWS credentials.

```bash
git clone https://github.com/lolstershwjav/aws-cloud-security-hardening.git
cd aws-cloud-security-hardening
python -m unittest discover -s tests -v
python -m cloud_audit
```

Open `out/dashboard.html`. See [comparison results](reports/summary.json), [assessment](docs/assessment.md), and [optional lab deployment instructions](docs/deployment.md).

## Repository

- `cloud_audit/`: policy engine, CLI and report
- `fixtures/`: fictional before/after Terraform-shaped plans
- `terraform/`: separate hardened Terraform JSON configuration candidate
- `tests/`: regression and unknown-value tests
- `reports/`: deterministic output
- `docs/`: methodology, limitations and authorized sandbox extension

## Limitations

The project is a selected offline policy audit, not a comprehensive CSPM tool or an enterprise compliance assessment. The AWS template has been JSON-parsed but not Terraform-validated or deployed. CloudTrail and EBS checks run on fixtures only. No IAM effective access analysis, actual delivery of logs, Checkov or Prowler scan, or live cloud verification is claimed.

**Portfolio:** Abhijoy Sarkar · Cybersecurity and AI, Purdue University
