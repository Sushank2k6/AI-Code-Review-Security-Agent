"""Small deterministic regression benchmark. Not a substitute for a curated external corpus."""
from __future__ import annotations
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app import run_pipeline


def evaluate(fixtures):
    tp = fp = fn = tn = 0
    rows = []
    for item in fixtures:
        observed = {f.get("rule") for f in run_pipeline(item["code"], item["language"])["findings"]
                    if f.get("agent") != "CodeAnalysis"}
        expected = set(item["expected_rules"])
        hit, missed, extra = expected & observed, expected - observed, observed - expected
        tp += len(hit); fn += len(missed)
        if expected:
            fp += len(extra)
        else:
            fp += len(observed)
            tn += int(not observed)
        rows.append({"id": item["id"], "expected": sorted(expected), "observed": sorted(observed),
                     "true_positive": sorted(hit), "false_negative": sorted(missed),
                     "unexpected": sorted(extra), "pass": not missed and (bool(expected) or not observed)})
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"fixture_count": len(fixtures), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
            "false_positive_rate_on_clean_fixtures": round(fp / (fp + tn), 4) if fp + tn else 0.0,
            "fixture_pass_rate": round(sum(r["pass"] for r in rows) / len(rows), 4) if rows else 1.0,
            "warning": "Tiny hand-authored regression set; metrics are not representative real-world accuracy.",
            "results": rows}

if __name__ == "__main__":
    fixtures = json.loads((Path(__file__).with_name("fixtures.json")).read_text(encoding="utf-8"))
    report = evaluate(fixtures)
    out = ROOT / "benchmark" / "latest-results.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report["fixture_pass_rate"] == 1 else 1)
