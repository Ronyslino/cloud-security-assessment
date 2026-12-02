"""CLI: python -m cloudsec samples/insecure-account.json"""
import sys
from .core import load, assess

r = assess(load(sys.argv[1] if len(sys.argv) > 1 else "insecure-account"))
print(f"{r['account']['alias']}  score {r['score']}/100  passed {r['passed']}/{len(r['results'])}  failed by severity {dict(r['sev'])}")
for f in r["failed"]:
    print(f"  FAIL {f['severity']:8} {f['id']:7} CIS {f['cis']:6} {f['title']}  -> {', '.join(f['resources'])}")
