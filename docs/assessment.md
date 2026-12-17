# Security control assessment

The 16 policy assertions cover eight AWS resource types: S3 public access (four assertions), versioning, encryption, ownership, security group ingress, CloudWatch retention, IAM policy actions/resources (two), CloudTrail logging/region/validation/global events (four), and EBS encryption.

Baseline: 16 explicit failed assertions. Hardened fixture: 16 explicit passes. Comparison: 16 fail-to-pass changes and zero pass-to-fail changes. This measures a deterministic ruleset's response to selected fixture changes, not a benchmark of AWS account security or a validation of provider behavior.

A missing resource, deleted resource, missing value, invalid policy JSON, or computed value is marked unknown rather than pass. There is no claim that missing resources necessarily represent vulnerability; applicability and required resources depend on the architecture. The template is a separate subset of the mock inventory.

Security group scope checks only unrestricted IPv4/IPv6 ingress in the inspected security group, not separately managed rules, route reachability or all CIDR ranges. IAM scope checks reject certain wildcard patterns, not the totality of effective access. S3 encryption assertion checks algorithm, not key governance. CloudTrail control states do not prove events were delivered. No budget, MFA, account policy or runtime encryption checks were executed.
