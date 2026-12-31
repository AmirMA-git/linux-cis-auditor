#!/usr/bin/env python3
"""Fleet compliance drift analyzer & SARIF 2.1.0 exporter for secops-bastion-audit."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List


def load_snapshot(path: Path) -> Dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def compute_drift(baseline: Dict[str, Any], current: Dict[str, Any]) -> Dict[str, Any]:
    base_map = {item["id"]: item for item in baseline.get("findings", [])}
    curr_map = {item["id"]: item for item in current.get("findings", [])}

    regressions: List[Dict[str, Any]] = []
    remediations: List[Dict[str, Any]] = []
    persistent_failures: List[Dict[str, Any]] = []

    for cid, curr in curr_map.items():
        prev = base_map.get(cid)
        prev_status = prev["status"] if prev else "NEW"
        curr_status = curr["status"]

        if prev_status in ("PASS", "WARN", "NEW") and curr_status == "FAIL":
            regressions.append({**curr, "previous_status": prev_status})
        elif prev_status == "FAIL" and curr_status == "PASS":
            remediations.append({**curr, "previous_status": prev_status})
        elif prev_status == "FAIL" and curr_status == "FAIL":
            persistent_failures.append(curr)

    base_score = int(baseline.get("summary", {}).get("score", 0))
    curr_score = int(current.get("summary", {}).get("score", 0))

    return {
        "host": current.get("host", "unknown"),
        "baseline_timestamp": baseline.get("timestamp_utc", ""),
        "current_timestamp": current.get("timestamp_utc", ""),
        "baseline_score": base_score,
        "current_score": curr_score,
        "score_delta": curr_score - base_score,
        "regressions": regressions,
        "remediations": remediations,
        "persistent_failures": persistent_failures,
    }


def to_sarif(snapshot: Dict[str, Any]) -> Dict[str, Any]:
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    results = []
    rules = []
    for f in snapshot.get("findings", []):
        rules.append({
            "id": f["id"],
            "name": f["title"].replace(" ", ""),
            "shortDescription": {"text": f"{f['cis']} — {f['title']}"},
        })
        if f["status"] != "FAIL":
            continue
        results.append({
            "ruleId": f["id"],
            "level": level_map.get(f["severity"], "warning"),
            "message": {"text": f"[{f['cis']}] {f['title']}: {f['detail']}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f"host://{snapshot.get('host', 'linux-node')}"}
                }
            }],
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "secops-bastion-audit",
                    "version": "1.0.0",
                    "rules": rules,
                }
            },
            "results": results,
        }],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze Linux hardening drift between two bastion-audit snapshots.")
    parser.add_argument("--baseline", required=True, type=Path, help="Baseline audit JSON")
    parser.add_argument("--current", required=True, type=Path, help="Current audit JSON")
    parser.add_argument("--sarif-out", type=Path, help="Write SARIF 2.1.0 security report for CI/CD")
    parser.add_argument("--fail-on-regression", action="store_true", help="Exit with code 2 on any security regression")
    args = parser.parse_args()

    baseline = load_snapshot(args.baseline)
    current = load_snapshot(args.current)
    drift = compute_drift(baseline, current)

    print("========================================================================")
    print(f" BASTION FLEET DRIFT REPORT // HOST: {drift['host']}")
    print("========================================================================")
    print(f" Baseline Score : {drift['baseline_score']}/100 ({drift['baseline_timestamp']})")
    print(f" Current Score  : {drift['current_score']}/100 ({drift['current_timestamp']})")
    print(f" Delta          : {drift['score_delta']:+d} pts")
    print(f" Regressions    : {len(drift['regressions'])} | Remediations: {len(drift['remediations'])}")
    print("------------------------------------------------------------------------")

    for r in drift["regressions"]:
        print(f" [REGRESSION] {r['id']} ({r['cis']} | {r['severity']}) {r['previous_status']} -> FAIL: {r['detail']}")
    for r in drift["remediations"]:
        print(f" [REMEDIATED] {r['id']} ({r['cis']}) FAIL -> PASS: {r['detail']}")

    if args.sarif_out:
        args.sarif_out.parent.mkdir(parents=True, exist_ok=True)
        args.sarif_out.write_text(json.dumps(to_sarif(current), indent=2), encoding="utf-8")
        print(f" SARIF 2.1.0 report written to: {args.sarif_out}")

    if args.fail_on_regression and drift["regressions"]:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
