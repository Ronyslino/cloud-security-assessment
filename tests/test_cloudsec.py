from cloudsec.core import load, assess


def test_insecure_sample():
    r = assess(load("insecure-account"))
    assert r["score"] == 9 and r["passed"] == 5 and len(r["results"]) == 23
    failed = {f["id"]: f["resources"] for f in r["failed"]}
    assert failed["S3-01"] == ["acme-public-assets", "acme-customer-exports"]
    assert "policy dev-all" in failed["IAM-06"]
    assert failed["EC2-02"] == ["debug"]


def test_hardened_sample_passes_everything():
    r = assess(load("hardened-account"))
    assert r["score"] == 100 and not r["failed"]


def test_wildcard_policy_detected():
    a = load("hardened-account")
    a["iam"]["custom_policies"].append({"name": "oops", "statements": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    assert "policy oops" in next(f for f in assess(a)["failed"] if f["id"] == "IAM-06")["resources"]
