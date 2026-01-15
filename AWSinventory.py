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

#!/usr/bin/env python3
import argparse
import json
import sys
import time
from collections import defaultdict

import boto3
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError

# ---------------------------
# Core AWS enumeration helpers
# ---------------------------

def get_all_regions(session):
    """Return a list of region names available to the account."""
    try:
        ec2 = session.client("ec2", region_name="us-east-1")
        resp = ec2.describe_regions()
        return [r["RegionName"] for r in resp.get("Regions", [])]
    except ClientError as e:
        print(f"Error retrieving regions: {e}", file=sys.stderr)
        return []

def list_ec2_instances(session, region):
    """List EC2 instances in a region."""
    instances = []
    try:
        ec2 = session.client("ec2", region_name=region)
        paginator = ec2.get_paginator("describe_instances")
        for page in paginator.paginate():
            for reservation in page.get("Reservations", []):
                for inst in reservation.get("Instances", []):
                    instances.append({
                        "InstanceId": inst.get("InstanceId"),
                        "InstanceType": inst.get("InstanceType"),
                        "State": inst.get("State", {}).get("Name"),
                        "AvailabilityZone": inst.get("Placement", {}).get("AvailabilityZone"),
                        "VpcId": inst.get("VpcId"),
                        "SubnetId": inst.get("SubnetId"),
                        "LaunchTime": inst.get("LaunchTime").isoformat() if inst.get("LaunchTime") else None,
                        "Tags": inst.get("Tags", [])
                    })
    except EndpointConnectionError:
        pass
    except ClientError as e:
        print(f"[{region}] EC2 error: {e}", file=sys.stderr)
    return instances

def list_ebs_volumes(session, region):
    """List EBS volumes in a region."""
    volumes = []
    try:
        ec2 = session.client("ec2", region_name=region)
        paginator = ec2.get_paginator("describe_volumes")
        for page in paginator.paginate():
            for v in page.get("Volumes", []):
                volumes.append({
                    "VolumeId": v.get("VolumeId"),
                    "State": v.get("State"),
                    "SizeGiB": v.get("Size"),
                    "VolumeType": v.get("VolumeType"),
                    "Iops": v.get("Iops"),
                    "Throughput": v.get("Throughput"),
                    "Encrypted": v.get("Encrypted"),
                    "KmsKeyId": v.get("KmsKeyId"),
                    "SnapshotId": v.get("SnapshotId"),
                    "AvailabilityZone": v.get("AvailabilityZone"),
                    "MultiAttachEnabled": v.get("MultiAttachEnabled"),
                    "CreateTime": v.get("CreateTime").isoformat() if v.get("CreateTime") else None,
                    "Tags": v.get("Tags", []),
                    "Attachments": [
                        {
                            "InstanceId": a.get("InstanceId"),
                            "Device": a.get("Device"),
                            "State": a.get("State"),
                            "AttachTime": a.get("AttachTime").isoformat() if a.get("AttachTime") else None,
                            "DeleteOnTermination": a.get("DeleteOnTermination")
                        }
                        for a in v.get("Attachments", [])
                    ]
                })
    except EndpointConnectionError:
        pass
    except ClientError as e:
        print(f"[{region}] EBS error: {e}", file=sys.stderr)
    return volumes

def list_rds_instances(session, region):
    """List RDS DB instances in a region."""
    dbs = []
    try:
        rds = session.client("rds", region_name=region)
        paginator = rds.get_paginator("describe_db_instances")
        for page in paginator.paginate():
            for db in page.get("DBInstances", []):
                dbs.append({
                    "DBInstanceIdentifier": db.get("DBInstanceIdentifier"),
                    "DBInstanceClass": db.get("DBInstanceClass"),
                    "Engine": db.get("Engine"),
                    "EngineVersion": db.get("EngineVersion"),
                    "DBInstanceStatus": db.get("DBInstanceStatus"),
                    "MultiAZ": db.get("MultiAZ"),
                    "AvailabilityZone": db.get("AvailabilityZone"),
                    "DBSubnetGroup": db.get("DBSubnetGroup", {}).get("DBSubnetGroupName"),
                    "VpcSecurityGroups": [sg.get("VpcSecurityGroupId") for sg in db.get("VpcSecurityGroups", [])],
                    "Endpoint": db.get("Endpoint", {}),
                    "Tags": get_rds_tags_safe(rds, db.get("DBInstanceArn"))
                })
    except EndpointConnectionError:
        pass
    except ClientError as e:
        print(f"[{region}] RDS error: {e}", file=sys.stderr)
    return dbs

def get_rds_tags_safe(rds_client, arn):
    """Get RDS resource tags (safe: handles lack of permission or missing ARN)."""
    if not arn:
        return []
    try:
        resp = rds_client.list_tags_for_resource(ResourceName=arn)
        return resp.get("TagList", [])
    except ClientError:
        return []

def list_s3_buckets_with_region(session):
    """List all S3 buckets and determine their regions (per account)."""
    buckets = []
    try:
        s3 = session.client("s3")
        resp = s3.list_buckets()
        for b in resp.get("Buckets", []):
            name = b.get("Name")
            region = None
            try:
                loc = s3.get_bucket_location(Bucket=name).get("LocationConstraint")
                # LocationConstraint can be None (us-east-1) or the special legacy value "EU" (eu-west-1)
                if loc is None:
                    region = "us-east-1"
                elif loc == "EU":
                    region = "eu-west-1"
                else:
                    region = loc
            except ClientError as e:
                print(f"S3 get_bucket_location error for {name}: {e}", file=sys.stderr)
            buckets.append({
                "Name": name,
                "CreationDate": b.get("CreationDate").isoformat() if b.get("CreationDate") else None,
                "Region": region
            })
    except ClientError as e:
        print(f"S3 list_buckets error: {e}", file=sys.stderr)
    return buckets

def list_guardduty_status(session, region):
    """Check GuardDuty status (detectors) in a region."""
    status = {"enabled": False, "detectors": []}
    try:
        gd = session.client("guardduty", region_name=region)
        resp = gd.list_detectors()
        for det_id in resp.get("DetectorIds", []):
            det = {"DetectorId": det_id}
            try:
                d = gd.get_detector(DetectorId=det_id)
                det.update({
                    "status": d.get("status"),
                    "findingPublishingFrequency": d.get("findingPublishingFrequency"),
                    "dataSources": d.get("dataSources", {})
                })
            except ClientError as e:
                det["error"] = str(e)
            status["detectors"].append(det)
        status["enabled"] = len(status["detectors"]) > 0
    except EndpointConnectionError:
        pass
    except ClientError as e:
        print(f"[{region}] GuardDuty error: {e}", file=sys.stderr)
    return status

def discover_services_via_tagging(session, regions):
    """
    Best-effort discovery of 'services used' using the Resource Groups Tagging API.
    This only covers taggable resources supported by the API and may miss some services.
    Returns a sorted list of service names (e.g., 'ec2', 'rds', 's3').
    """
    services = set()
    for region in regions:
        try:
            tag = session.client("resourcegroupstaggingapi", region_name=region)
            pagination_token = None
            while True:
                kwargs = {}
                if pagination_token:
                    kwargs["PaginationToken"] = pagination_token
                resp = tag.get_resources(**kwargs)
                for res in resp.get("ResourceTagMappingList", []):
                    arn = res.get("ResourceARN", "")
                    parts = arn.split(":")
                    if len(parts) >= 6:
                        service = parts[2]
                        if service:
                            services.add(service)
                pagination_token = resp.get("PaginationToken")
                if not pagination_token:
                    break
        except EndpointConnectionError:
            continue
        except ClientError as e:
            print(f"[{region}] Tagging API error: {e}", file=sys.stderr)
            continue
    return sorted(services)

# ---------------------------
# Multi-account helpers
# ---------------------------

def get_identity(session):
    """Return caller identity info including account ID and partition."""
    sts = session.client("sts")
    ident = sts.get_caller_identity()
    arn = ident.get("Arn", "")
    parts = arn.split(":")
    partition = parts[1] if len(parts) > 1 else (session._session.get_config_variable('partition') or "aws")
    return {"account_id": ident.get("Account"), "arn": arn, "partition": partition}

def build_role_arn(partition, account_id, role_name):
    return f"arn:{partition}:iam::{account_id}:role/{role_name}"

def assume_role(session, role_arn, session_name, external_id=None):
    """Assume a role and return a new boto3.Session for the target account."""
    sts = session.client("sts")
    kwargs = {"RoleArn": role_arn, "RoleSessionName": session_name}
    if external_id:
        kwargs["ExternalId"] = external_id
    creds = sts.assume_role(**kwargs)["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"]
    )

def sessions_from_profiles(profiles):
    """Create sessions from one or more CLI profiles."""
    sessions = []
    for profile in profiles:
        try:
            sess = boto3.Session(profile_name=profile)
            ident = get_identity(sess)
            sessions.append({
                "session": sess,
                "account_id": ident["account_id"],
                "account_name": None,
                "partition": ident["partition"],
                "source": f"profile:{profile}"
            })
        }        except Exception as e:
            print(f"Failed to create session from profile '{profile}': {e}", file=sys.stderr)
    return sessions

def list_org_accounts(source_session, include_suspended=False):
    """Return a list of {'account_id', 'account_name'} from AWS Organizations."""
    accounts = []
    try:
        org = source_session.client("organizations")
        paginator = org.get_paginator("list_accounts")
        for page in paginator.paginate():
            for acct in page.get("Accounts", []):
                status = acct.get("Status")
                if status == "ACTIVE" or (include_suspended and status == "SUSPENDED"):
                    accounts.append({"account_id": acct.get("Id"), "account_name": acct.get("Name")})
    except ClientError as e:
        print(f"Organizations list_accounts error: {e}", file=sys.stderr)
    return accounts

def sessions_from_accounts(source_session, account_ids, role_name, external_id=None, include_names=None):
    """Assume into provided account IDs using the specified role name."""
    base_ident = get_identity(source_session)
    sessions = []
    for acct_id in account_ids:
        try:
            role_arn = build_role_arn(base_ident["partition"], acct_id, role_name)
            sess = assume_role(source_session, role_arn, f"inventory-{acct_id}", external_id=external_id)
            ident = get_identity(sess)
            acct_name = None
            if include_names and isinstance(include_names, dict):
                acct_name = include_names.get(acct_id)
            sessions.append({
                "session": sess,
                "account_id": ident["account_id"],
                "account_name": acct_name,
                "partition": ident["partition"],
                "source": f"assumed-role:{role_arn}"
            })
        }        except ClientError as e:
            print(f"AssumeRole into {acct_id} failed: {e}", file=sys.stderr)
        except Exception as e:
            print(f"Error assuming into {acct_id}: {e}", file=sys.stderr)
    return sessions

# ---------------------------
# Aggregation / main
# ---------------------------

def scan_account(session_obj, specified_regions=None, discover_services=False):
    """
    Scan a single account session for resources. Returns an account inventory dict.
    session_obj: dict with keys session, account_id, account_name, partition, source
    """
    sess = session_obj["session"]
    account_id = session_obj.get("account_id")
    account_name = session_obj.get("account_name")
    partition = session_obj.get("partition")
    source = session_obj.get("source")

    regions = specified_regions if specified_regions else get_all_regions(sess)
    if not regions:
        regions = []

    result = {
        "account_id": account_id,
        "account_name": account_name,
        "source": source,
        "partition": partition,
        "regions": regions,
        "ec2": defaultdict(list),
        "ebs": defaultdict(list),
        "rds": defaultdict(list),
        "s3": [],
        "guardduty": {},
        "services_used": []
    }

    # S3 (global)
    result["s3"] = list_s3_buckets_with_region(sess)

    # Per-region enumeration
    for region in regions:
        result["ec2"][region] = list_ec2_instances(sess, region)
        result["ebs"][region] = list_ebs_volumes(sess, region)
        result["rds"][region] = list_rds_instances(sess, region)
        result["guardduty"][region] = list_guardduty_status(sess, region)

    # Optional: discover services via Tagging API
    if discover_services:
        inferred = discover_services_via_tagging(sess, regions)
        # Include the services we certainly used in this script
        if any(result["ec2"][r] for r in regions): inferred.append("ec2")
        if any(result["ebs"][r] for r in regions): inferred.append("ebs")
        if any(result["rds"][r] for r in regions): inferred.append("rds")
        if result["s3"]: inferred.append("s3")
        if any(result["guardduty"][r].get("enabled") for r in regions): inferred.append("guardduty")
        result["services_used"] = sorted(set(inferred))
    else:
        minimal = set()
        if any(result["ec2"][r] for r in regions): minimal.add("ec2")
        if any(result["ebs"][r] for r in regions): minimal.add("ebs")
        if any(result["rds"][r] for r in regions): minimal.add("rds")
        if result["s3"]: minimal.add("s3")
        if any(result["guardduty"][r].get("enabled") for r in regions): minimal.add("guardduty")
        result["services_used"] = sorted(minimal)

    # Convert defaultdicts to regular dicts for clean JSON
    result["ec2"] = dict(result["ec2"])
    result["ebs"] = dict(result["ebs"])
    result["rds"] = dict(result["rds"])
    return result

def main():
    parser = argparse.ArgumentParser(
        description="Enumerate AWS resources (EC2, EBS, RDS, S3, GuardDuty) across one or multiple accounts using boto3."
    )
    # Target selection
    parser.add_argument("--profiles", nargs="*", help="AWS CLI profile names to scan (e.g., --profiles default dev prod).")
    parser.add_argument("--source-profile", help="Profile used as the source credentials when assuming into other accounts.")
    parser.add_argument("--accounts", nargs="*", help="Account IDs to scan by assuming a role in each.")
    parser.add_argument("--role-name", help="Role name to assume in target accounts (required if --accounts or --org-enumerate is used).")
    parser.add_argument("--external-id", help="Optional external ID used for STS AssumeRole.")
    parser.add_argument("--org-enumerate", action="store_true",
                        help="Enumerate accounts via AWS Organizations (requires permissions in the management account).")
    parser.add_argument("--include-suspended", action="store_true",
                        help="Include suspended accounts when enumerating via Organizations.")
    # Scan scope
    parser.add_argument("--regions", nargs="*", help="Specific regions to query (default: all available in each account).")
    parser.add_argument("--discover-services", action="store_true",
                        help="Attempt to infer services used via the Resource Groups Tagging API.")
    args = parser.parse_args()

    try:
        target_sessions = []

        # 1) Sessions from profiles
        if args.profiles:
            target_sessions.extend(sessions_from_profiles(args.profiles))

        # 2) Sessions from Organizations via source profile
        if args.org_enumerate:
            if not args.role_name:
                print("--role-name is required when using --org-enumerate.", file=sys.stderr)
                sys.exit(2)
            source_sess = boto3.Session(profile_name=args.source_profile) if args.source_profile else boto3.Session()
            org_accounts = list_org_accounts(source_sess, include_suspended=args.include_suspended)
            acct_ids = [a["account_id"] for a in org_accounts]
            names_map = {a["account_id"]: a.get("account_name") for a in org_accounts}
            target_sessions.extend(sessions_from_accounts(
                source_sess, acct_ids, role_name=args.role_name, external_id=args.external_id, include_names=names_map
            ))

        # 3) Sessions by explicitly provided account IDs via source profile and role name
        if args.accounts:
            if not args.role_name:
                print("--role-name is required when using --accounts.", file=sys.stderr)
                sys.exit(2)
            source_sess = boto3.Session(profile_name=args.source_profile) if args.source_profile else boto3.Session()
            target_sessions.extend(sessions_from_accounts(
                source_sess, args.accounts, role_name=args.role_name, external_id=args.external_id
            ))

        # 4) Fallback: if no targets specified, use the default session
        if not target_sessions:
            sess = boto3.Session()
            ident = get_identity(sess)
            target_sessions.append({
                "session": sess,
                "account_id": ident["account_id"],
                "account_name": None,
                "partition": ident["partition"],
                "source": "default-session"
            })

        # Deduplicate by account_id (keep first occurrence)
        dedup = {}
        for t in target_sessions:
            acct_id = t.get("account_id")
            if acct_id and acct_id not in dedup:
                dedup[acct_id] = t
        target_sessions = list(dedup.values())

        inventory = {
            "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "accounts": []
        }

        for t in target_sessions:
            account_inv = scan_account(t, specified_regions=args.regions, discover_services=args.discover_services)
            inventory["accounts"].append(account_inv)

        print(json.dumps(inventory, indent=2, default=str))

    except NoCredentialsError:
        print("AWS credentials not found. Configure credentials via environment variables or AWS config files.", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Unexpected error: {e}", file=sys.stderr)
        sys.exit(2)

if __name__ == "__main__":
    main()