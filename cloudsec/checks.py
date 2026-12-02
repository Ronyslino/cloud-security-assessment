"""Checks inspired by the CIS AWS Foundations Benchmark. Each check: (id, service, title, severity, cis_ref, function)."""
from __future__ import annotations

ADMIN = {"AdministratorAccess"}
RISKY_PORTS = {22: "SSH", 3389: "RDP", 5432: "PostgreSQL", 3306: "MySQL", 1433: "MS SQL", 6379: "Redis", 27017: "MongoDB"}
CHECKS = []


def check(cid, service, title, severity, cis):
    def deco(fn):
        CHECKS.append(dict(id=cid, service=service, title=title, severity=severity, cis=cis, fn=fn))
        return fn
    return deco


@check("IAM-01", "IAM", "Root account has MFA", "critical", "1.5")
def _(a): return [] if a["iam"]["root"]["mfa"] else ["root"]

@check("IAM-02", "IAM", "Root account has no access keys", "critical", "1.4")
def _(a): return ["root"] if a["iam"]["root"]["access_keys"] else []

@check("IAM-03", "IAM", "Console users have MFA", "high", "1.10")
def _(a): return [u["name"] for u in a["iam"]["users"] if u["console"] and not u["mfa"]]

@check("IAM-04", "IAM", "Access keys rotated within 90 days", "medium", "1.14")
def _(a): return [f"{u['name']} ({k['age_days']}d)" for u in a["iam"]["users"] for k in u["keys"] if k["age_days"] > 90]

@check("IAM-05", "IAM", "Unused credentials (45+ days) removed", "medium", "1.12")
def _(a): return [u["name"] for u in a["iam"]["users"] for k in u["keys"] if k["last_used_days"] > 45]

@check("IAM-06", "IAM", "No user or policy grants full admin (*:*)", "high", "1.16")
def _(a):
    out = [u["name"] for u in a["iam"]["users"] if ADMIN & set(u["policies"])]
    for p in a["iam"].get("custom_policies", []):
        for s in p["statements"]:
            if s["Effect"] == "Allow" and s["Action"] in ("*", ["*"]) and s["Resource"] in ("*", ["*"]):
                out.append(f"policy {p['name']}")
    return out

@check("IAM-07", "IAM", "Password policy: 14+ chars, symbols, reuse prevention", "medium", "1.8-1.9")
def _(a):
    p = a["iam"]["password_policy"]
    return [] if p["min_length"] >= 14 and p["require_symbols"] and p["reuse_prevention"] >= 24 else ["password policy"]

@check("S3-01", "S3", "No public buckets", "critical", "2.1.4")
def _(a): return [b["name"] for b in a["s3"] if b["public"]]

@check("S3-02", "S3", "Block Public Access enabled", "high", "2.1.4")
def _(a): return [b["name"] for b in a["s3"] if not b["block_public_access"]]

@check("S3-03", "S3", "Default encryption enabled", "high", "2.1.1")
def _(a): return [b["name"] for b in a["s3"] if not b["encryption"]]

@check("S3-04", "S3", "Versioning enabled", "low", "2.1.3")
def _(a): return [b["name"] for b in a["s3"] if not b["versioning"]]

@check("EC2-01", "EC2", "No security group opens admin/database ports to 0.0.0.0/0", "critical", "5.2")
def _(a): return [f"{g['name']}: {RISKY_PORTS[r['port']]} {r['port']}" for g in a["ec2"]["security_groups"] for r in g["ingress"]
                  if r["cidr"] == "0.0.0.0/0" and r["port"] in RISKY_PORTS]

@check("EC2-02", "EC2", "No security group allows all traffic from the internet", "critical", "5.2")
def _(a): return [g["name"] for g in a["ec2"]["security_groups"] for r in g["ingress"] if r["cidr"] == "0.0.0.0/0" and r["port"] == "all"]

@check("EC2-03", "EC2", "EBS default encryption enabled", "medium", "2.2.1")
def _(a): return [] if a["ec2"]["ebs_default_encryption"] else ["account default"]

@check("EC2-04", "EC2", "Instances require IMDSv2", "medium", "5.6")
def _(a): return [i["name"] for i in a["ec2"]["instances"] if not i["imdsv2"]]

@check("RDS-01", "RDS", "Databases not publicly accessible", "critical", "2.3.3")
def _(a): return [d["id"] for d in a["rds"] if d["public"]]

@check("RDS-02", "RDS", "Databases encrypted at rest", "high", "2.3.1")
def _(a): return [d["id"] for d in a["rds"] if not d["encrypted"]]

@check("RDS-03", "RDS", "Backups kept 7+ days", "medium", "—")
def _(a): return [f"{d['id']} ({d['backup_days']}d)" for d in a["rds"] if d["backup_days"] < 7]

@check("LOG-01", "Logging", "CloudTrail multi-region", "high", "3.1")
def _(a): t = a["logging"]["cloudtrail"]; return [] if t["enabled"] and t["multi_region"] else ["cloudtrail"]

@check("LOG-02", "Logging", "CloudTrail log file validation", "medium", "3.2")
def _(a): return [] if a["logging"]["cloudtrail"]["log_validation"] else ["cloudtrail"]

@check("LOG-03", "Logging", "GuardDuty enabled", "high", "—")
def _(a): return [] if a["logging"]["guardduty"] else ["guardduty"]

@check("LOG-04", "Logging", "AWS Config enabled", "medium", "3.3")
def _(a): return [] if a["logging"]["config"] else ["config"]

@check("KMS-01", "KMS", "Customer keys rotated", "medium", "3.6")
def _(a): return [k["alias"] for k in a["kms"] if not k["rotation"]]
