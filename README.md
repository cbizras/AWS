"""Usage examples:

Scan a single default account: python inventory.py
Scan specific profiles: python inventory.py --profiles default dev prod
Enumerate all accounts in AWS Organizations (from the management account) and assume OrganizationAccountAccessRole in each: python inventory.py --org-enumerate --source-profile management --role-name OrganizationAccountAccessRole
Scan a specific list of account IDs by assuming a role from a source profile: python inventory.py --accounts 111111111111 222222222222 --source-profile myadmin --role-name AuditRole
Limit to specific regions and include best-effort services discovery: python inventory.py --profiles prod --regions us-east-1 us-west-2 --discover-services

Required IAM permissions:

In target accounts (read-only):
ec2:DescribeRegions
ec2:DescribeInstances
ec2:DescribeVolumes
rds:DescribeDBInstances
rds:ListTagsForResource (optional, for RDS tags)
s3:ListAllMyBuckets
s3:GetBucketLocation
guardduty:ListDetectors
guardduty:GetDetector
resourcegroupstaggingapi:GetResources (only if you use --discover-services)

In the source (management) account when using --org-enumerate:
organizations:ListAccounts

For role assumption:
sts:AssumeRole (granted to your source principal; the target role trust policy must allow assumption, possibly with an ExternalId if configured)
Notes and recommendations:

“Services used” is best-effort. The Tagging API only covers taggable resources; it won’t inventory every possible service. For broader coverage, consider AWS Resource Explorer (requires an index) or analyzing CloudTrail logs.
Some regions may be disabled or unsupported in your account; the script will skip those gracefully.
To persist output, redirect to a file from your shell (e.g., python inventory.py > inventory.json)."""

