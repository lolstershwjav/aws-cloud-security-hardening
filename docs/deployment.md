# Scope, evidence, and optional AWS sandbox extension

This is an **offline plan assessment**. No cloud credentials, AWS API calls, or cloud resources were created. The fictional before/after plan objects are not Terraform-generated and intentionally do not exactly mirror provider-computed values. Insecure baseline fixtures are ordinary JSON, not deployable infrastructure.

The Terraform JSON template is a distinct, hardened candidate subset: private S3 bucket with public access blocks, versioning/encryption and ownership, isolated VPC/security group, CloudWatch log group with retention, and an unattached scoped IAM policy. CloudTrail and EBS are represented in fixture assessments only; a deployment of the subset does not establish all 16 controls. Terraform CLI/provider validation, Checkov and Prowler execution are not verified here.

## Authorized live follow-up

1. Use a dedicated, authorized AWS sandbox with reviewed IAM permissions and budget notifications. Budget alerts do not guarantee a hard spending limit. Use unique bucket/log group names and no sensitive object data.
2. Install a reviewed version of Terraform and the official AWS provider, then validate the template with `terraform -chdir=terraform init` and `terraform -chdir=terraform validate`. Review all provider behavior and costs before any apply.
3. Create a plan with `terraform -chdir=terraform plan -out=lab.tfplan -var='bucket_name=YOUR_UNIQUE_SANDBOX_NAME'`. Do not apply without authorization. Export to a protected location with `terraform -chdir=terraform show -json lab.tfplan > private/lab-plan.json` (create the private directory first). Plan JSON can contain sensitive values, so never commit raw exports.
4. Run `python -m cloud_audit --before fixtures/before.json --after private/lab-plan.json --output out/live`. The baseline is still fictional; for meaningful comparative evaluation use matched plan snapshots from the same authorized environment. Investigate unknown values rather than treating them as compliant.
5. Optionally evaluate Terraform using Checkov and authorized AWS configuration with Prowler, then reconcile discrepancies. Review IAM effective permissions carefully: this lab checks limited syntactic patterns, not IAM evaluation, inherited SCPs, account-level policy, or conditions.
6. If deploying is authorized, record plan approval, apply results, observed control states and costs, and promptly remove resources, checking retained versions, logs and other billable assets. There is no deployment automation in this repo.

## Sources
- [Terraform JSON output format](https://developer.hashicorp.com/terraform/internals/json-format)
- [Terraform show JSON sensitive output](https://developer.hashicorp.com/terraform/cli/commands/show)
- [Amazon S3 public access settings](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
- [CloudTrail trail scope](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-trails.html)
- [CloudTrail integrity validation](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html)
