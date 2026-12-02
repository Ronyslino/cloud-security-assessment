from __future__ import annotations
import json
from collections import Counter, defaultdict
from pathlib import Path
from .checks import CHECKS

ROOT = Path(__file__).resolve().parents[1]
WEIGHT = {"critical": 10, "high": 5, "medium": 2, "low": 1}


def samples():
    return sorted(p.stem for p in (ROOT / "samples").glob("*.json"))


def load(name_or_path) -> dict:
    p = Path(name_or_path)
    if not p.exists():
        p = ROOT / "samples" / f"{name_or_path}.json"
    return json.loads(p.read_text())


def assess(acct: dict) -> dict:
    results = []
    for c in CHECKS:
        bad = c["fn"](acct)
        results.append(dict(id=c["id"], service=c["service"], title=c["title"], severity=c["severity"], cis=c["cis"],
                            passed=not bad, resources=bad))
    total = sum(WEIGHT[r["severity"]] for r in results)
    ok = sum(WEIGHT[r["severity"]] for r in results if r["passed"])
    by_service = defaultdict(lambda: [0, 0])
    for r in results:
        by_service[r["service"]][0] += r["passed"]
        by_service[r["service"]][1] += 1
    failed = [r for r in results if not r["passed"]]
    return dict(account=acct["account"], results=results, score=round(ok / total * 100),
                passed=len(results) - len(failed), failed=failed, by_service=dict(by_service),
                sev=Counter(r["severity"] for r in failed))
