"""Export a real AWS account into the JSON format used by this tool (read-only).

Requires: pip install boto3, and credentials with the AWS managed policy `SecurityAudit`.
Usage:    python collect_aws.py > my-account.json && python -m cloudsec my-account.json
Note: only the fields used by the checks are collected; review the output before sharing it.
"""
import csv
import io
import json
import time
from datetime import datetime, timezone

import boto3

now = datetime.now(timezone.utc)
iam, s3, ec2 = boto3.client("iam"), boto3.client("s3"), boto3.client("ec2")
days = lambda d: (now - d).days if d else 10_000

iam.generate_credential_report()
for _ in range(10):
    try:
        rep = iam.get_credential_report(); break
    except iam.exceptions.CredentialReportNotReadyException:
        time.sleep(2)
rows = list(csv.DictReader(io.StringIO(rep["Content"].decode())))
root = next(r for r in rows if r["user"] == "<root_account>")
users = []
for r in rows:
    if r["user"] == "<root_account>":
        continue
    keys = []
    for k in ("1", "2"):
        if r[f"access_key_{k}_active"] == "true":
            rot = datetime.fromisoformat(r[f"access_key_{k}_last_rotated"].replace("Z", "+00:00"))
            lu = r[f"access_key_{k}_last_used_date"]
            keys.append({"age_days": days(rot), "last_used_days": days(datetime.fromisoformat(lu.replace("Z", "+00:00"))) if lu not in ("N/A", "") else 10_000})
    pols = [p["PolicyName"] for p in iam.list_attached_user_policies(UserName=r["user"])["AttachedPolicies"]]
    users.append({"name": r["user"], "console": r["password_enabled"] == "true", "mfa": r["mfa_active"] == "true", "keys": keys, "policies": pols})
try:
    pp = iam.get_account_password_policy()["PasswordPolicy"]
except iam.exceptions.NoSuchEntityException:
    pp = {}
custom = []
for p in iam.list_policies(Scope="Local")["Policies"]:
    doc = iam.get_policy_version(PolicyArn=p["Arn"], VersionId=p["DefaultVersionId"])["PolicyVersion"]["Document"]
    st = doc["Statement"] if isinstance(doc["Statement"], list) else [doc["Statement"]]
    custom.append({"name": p["PolicyName"], "statements": [{"Effect": s.get("Effect"), "Action": s.get("Action"), "Resource": s.get("Resource")} for s in st]})

buckets = []
for b in s3.list_buckets()["Buckets"]:
    n = b["Name"]
    def safe(f, default):
        try: return f()
        except Exception: return default
    bpa = safe(lambda: all(s3.get_public_access_block(Bucket=n)["PublicAccessBlockConfiguration"].values()), False)
    buckets.append({"name": n, "block_public_access": bpa,
                    "public": safe(lambda: s3.get_bucket_policy_status(Bucket=n)["PolicyStatus"]["IsPublic"], False),
                    "encryption": safe(lambda: bool(s3.get_bucket_encryption(Bucket=n)), False),
                    "versioning": safe(lambda: s3.get_bucket_versioning(Bucket=n).get("Status") == "Enabled", False),
                    "logging": safe(lambda: "LoggingEnabled" in s3.get_bucket_logging(Bucket=n), False)})

sgs = []
for g in ec2.describe_security_groups()["SecurityGroups"]:
    ing = []
    for p in g["IpPermissions"]:
        port = "all" if p.get("IpProtocol") == "-1" else p.get("FromPort")
        ing += [{"port": port, "cidr": r["CidrIp"]} for r in p.get("IpRanges", [])]
    sgs.append({"id": g["GroupId"], "name": g["GroupName"], "ingress": ing})
inst = [{"id": i["InstanceId"], "name": next((t["Value"] for t in i.get("Tags", []) if t["Key"] == "Name"), i["InstanceId"]),
         "public_ip": "PublicIpAddress" in i, "imdsv2": i.get("MetadataOptions", {}).get("HttpTokens") == "required"}
        for r in ec2.describe_instances()["Reservations"] for i in r["Instances"]]
rds = [{"id": d["DBInstanceIdentifier"], "public": d["PubliclyAccessible"], "encrypted": d["StorageEncrypted"],
        "backup_days": d["BackupRetentionPeriod"], "multi_az": d["MultiAZ"]} for d in boto3.client("rds").describe_db_instances()["DBInstances"]]
trails = boto3.client("cloudtrail").describe_trails()["trailList"]
gd = boto3.client("guardduty").list_detectors()["DetectorIds"]
cfg = boto3.client("config").describe_configuration_recorders()["ConfigurationRecorders"]
kms = boto3.client("kms")
keys = []
for k in kms.list_keys()["Keys"]:
    meta = kms.describe_key(KeyId=k["KeyId"])["KeyMetadata"]
    if meta["KeyManager"] == "CUSTOMER" and meta["KeyState"] == "Enabled":
        keys.append({"alias": k["KeyId"], "rotation": kms.get_key_rotation_status(KeyId=k["KeyId"])["KeyRotationEnabled"]})

out = {"account": {"id": boto3.client("sts").get_caller_identity()["Account"], "alias": "exported", "regions": [boto3.session.Session().region_name]},
       "iam": {"root": {"mfa": root["mfa_active"] == "true", "access_keys": int(root["access_key_1_active"] == "true") + int(root["access_key_2_active"] == "true"), "last_used_days": 0},
               "password_policy": {"min_length": pp.get("MinimumPasswordLength", 0), "require_symbols": pp.get("RequireSymbols", False),
                                   "max_age": pp.get("MaxPasswordAge"), "reuse_prevention": pp.get("PasswordReusePrevention", 0)},
               "users": users, "custom_policies": custom},
       "s3": buckets, "ec2": {"ebs_default_encryption": ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"], "instances": inst, "security_groups": sgs},
       "rds": rds,
       "logging": {"cloudtrail": {"enabled": bool(trails), "multi_region": any(t.get("IsMultiRegionTrail") for t in trails),
                                  "log_validation": any(t.get("LogFileValidationEnabled") for t in trails)},
                   "guardduty": bool(gd), "config": bool(cfg)},
       "kms": keys}
print(json.dumps(out, indent=2, default=str))
