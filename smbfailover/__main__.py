"""Command line entry point: ``python -m smbfailover run SCENARIO.json``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .engine import FailoverEngine
from .model import ScenarioError, load_scenario


def _print_summary(report_dict: dict) -> None:
    print(f"Scenario : {report_dict['name']}")
    print(f"Policy   : {report_dict['policy']}")
    print(f"Verdict  : {report_dict['verdict']}")
    metrics = report_dict.get("metrics", {})
    print(
        f"Failover : start={metrics.get('failover_start_ms')}ms "
        f"migration_rto={metrics.get('rto_migration_ms')}ms "
        f"recovery={metrics.get('recovery_time_ms')}ms "
        f"deadline={metrics.get('failover_deadline_ms')}ms"
    )
    load = report_dict.get("load", {})
    if load.get("baseline") and load.get("failover"):
        base = load["baseline"]
        fail = load["failover"]
        print(
            f"Load     : throughput {base['throughput_ops_s']} -> "
            f"{fail['throughput_ops_s']} ops/s (ratio {load.get('throughput_ratio')}); "
            f"P99 {base['p99_latency_ms']} -> {fail['p99_latency_ms']} ms "
            f"(ratio {load.get('p99_ratio')})"
        )
    print("Gates:")
    for gate in report_dict.get("slo_checks", []):
        marker = "PASS" if gate["pass"] else "FAIL"
        print(f"  [{marker}] {gate['id']}: {gate['detail']}")
    counts = report_dict.get("violation_counts", {})
    if counts:
        print(f"Violations: {json.dumps(counts, ensure_ascii=False, sort_keys=True)}")
    else:
        print("Violations: none")
    blocked = report_dict.get("blocked", [])
    if blocked:
        codes = {}
        for item in blocked:
            codes[item["code"]] = codes.get(item["code"], 0) + 1
        print(f"Enforced blocks/denials: {json.dumps(codes, ensure_ascii=False, sort_keys=True)}")
    memory = report_dict.get("memory", {})
    if memory:
        print("Memory peaks:")
        for name, snapshot in memory.items():
            print(
                f"  {name}: entries {snapshot.get('peak_entries')}/"
                f"{snapshot.get('max_entries')}, bytes {snapshot.get('peak_bytes')}/"
                f"{snapshot.get('max_bytes')}, rejections {snapshot.get('rejections', 0)}"
            )


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "run":
        argv = argv[1:]
    parser = argparse.ArgumentParser(
        prog="python -m smbfailover run",
        description="Validate SMB lease/oplock/durable-handle transparent failover scenarios.",
    )
    parser.add_argument("scenario", nargs="?", help="path to a scenario JSON file")
    parser.add_argument("--report", help="write the full JSON report to this path")
    parser.add_argument("--trace", help="write the narrative event trace as JSONL")
    parser.add_argument(
        "--policy", choices=["strict", "permissive"], default=None,
        help="override the scenario policy (strict enforces safety; permissive reproduces bugs)",
    )
    args = parser.parse_args(argv)

    if not args.scenario:
        parser.print_help()
        return 2

    try:
        scenario = load_scenario(args.scenario)
    except ScenarioError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    report = FailoverEngine(scenario, policy=args.policy).run()
    data = report.to_dict()
    _print_summary(data)

    if args.report:
        report_path = Path(args.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
            encoding="utf-8",
        )
        print(f"\nReport written to {report_path}")
    if args.trace:
        trace_path = Path(args.trace)
        trace_path.parent.mkdir(parents=True, exist_ok=True)
        with trace_path.open("w", encoding="utf-8") as handle:
            for record in data["trace"]:
                handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        print(f"Trace written to {trace_path}")

    return 0 if report.verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
