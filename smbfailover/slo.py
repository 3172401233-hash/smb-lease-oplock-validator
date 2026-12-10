"""Acceptance gates for the failover SLOs and resource bounds."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .workload import RunResult, percentile, subset_samples


@dataclass
class SloGate:
    id: str
    pass_ok: bool
    detail: str
    actual: Any
    threshold: Any

    def as_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "pass": bool(self.pass_ok),
            "detail": self.detail,
            "actual": self.actual,
            "threshold": self.threshold,
        }


def evaluate_slo(
    *,
    baseline: Optional[RunResult],
    failover: Optional[RunResult],
    recovery_time_ms: Optional[int],
    config: Any,
    unaffected_targets: Optional[List[str]] = None,
    capacity_snapshots: Optional[List[Dict[str, Any]]] = None,
    violation_count: int = 0,
) -> List[SloGate]:
    """Evaluate every quantitative acceptance criterion.

    Gates:
      * ``slo-failover-deadline``: critical-path recovery <= 10000 ms;
      * ``slo-throughput``: failover throughput / baseline >= 0.75;
      * ``slo-p99``: failover P99 / baseline P99 <= 1.20;
      * ``slo-unaffected``: untouched targets have zero failures and their
        P99 growth stays within the same 20% allowance;
      * ``memory-bounded``: every registry peak stays within its hard cap;
      * ``invariants-clean``: the monitor recorded no safety violation.
    """
    gates: List[SloGate] = []
    deadline = int(config.failover_deadline_ms)
    if recovery_time_ms is None:
        gates.append(SloGate("slo-failover-deadline", False, "no failover recovery timeline", None, f"<= {deadline} ms"))
    else:
        ok = recovery_time_ms <= deadline
        gates.append(
            SloGate(
                "slo-failover-deadline",
                ok,
                f"critical-path recovery {recovery_time_ms} ms vs deadline {deadline} ms",
                recovery_time_ms,
                f"<= {deadline} ms",
            )
        )

    min_ratio = float(config.min_throughput_ratio)
    if baseline is not None and failover is not None and baseline.throughput_ops_s > 0:
        throughput_ratio = failover.throughput_ops_s / baseline.throughput_ops_s
        ok = throughput_ratio >= min_ratio
        gates.append(
            SloGate(
                "slo-throughput",
                ok,
                f"throughput {failover.throughput_ops_s:.1f} ops/s vs baseline "
                f"{baseline.throughput_ops_s:.1f} ops/s (ratio {throughput_ratio:.3f})",
                round(throughput_ratio, 4),
                f">= {min_ratio:.2f}",
            )
        )

        max_growth = float(config.max_p99_increase_ratio)
        if baseline.p99_ms > 0:
            p99_ratio = failover.p99_ms / baseline.p99_ms
            ok = p99_ratio <= 1.0 + max_growth + 1e-9
            gates.append(
                SloGate(
                    "slo-p99",
                    ok,
                    f"P99 {failover.p99_ms:.3f} ms vs baseline {baseline.p99_ms:.3f} ms "
                    f"(ratio {p99_ratio:.3f})",
                    round(p99_ratio, 4),
                    f"<= {1.0 + max_growth:.2f}",
                )
            )
        else:
            gates.append(SloGate("slo-p99", False, "baseline P99 is zero", None, f"<= {1.0 + max_growth:.2f}"))

        unaffected = list(unaffected_targets or [])
        if unaffected:
            base_subset = subset_samples(baseline.samples, unaffected)
            fail_subset = subset_samples(failover.samples, unaffected)
            failures = sum(1 for sample in fail_subset if sample.status != "ok")
            base_p99 = percentile([s.latency_ms for s in base_subset], 0.99)
            fail_p99 = percentile([s.latency_ms for s in fail_subset], 0.99)
            ratio = (fail_p99 / base_p99) if base_p99 > 0 else 1.0
            ok = failures == 0 and ratio <= 1.0 + max_growth + 1e-9
            gates.append(
                SloGate(
                    "slo-unaffected",
                    ok,
                    f"unaffected targets {unaffected}: {len(fail_subset)} requests, "
                    f"{failures} failures, P99 ratio {ratio:.3f}",
                    {"requests": len(fail_subset), "failures": failures, "p99_ratio": round(ratio, 4)},
                    "0 failures and P99 ratio <= 1.20",
                )
            )

    for snapshot in capacity_snapshots or []:
        max_entries = snapshot.get("max_entries")
        max_bytes = snapshot.get("max_bytes")
        breached = (
            (max_entries is not None and snapshot.get("peak_entries", 0) > max_entries)
            or (max_bytes is not None and snapshot.get("peak_bytes", 0) > max_bytes)
        )
        gates.append(
            SloGate(
                f"memory-{snapshot.get('name')}",
                not breached,
                f"{snapshot.get('name')}: peak {snapshot.get('peak_entries', 0)} entries / "
                f"{snapshot.get('peak_bytes', 0)} bytes (caps {max_entries}/{max_bytes})",
                {
                    "peak_entries": snapshot.get("peak_entries"),
                    "peak_bytes": snapshot.get("peak_bytes"),
                    "rejections": snapshot.get("rejections", 0),
                },
                "peak <= cap",
            )
        )

    gates.append(
        SloGate(
            "invariants-clean",
            violation_count == 0,
            f"{violation_count} invariant violation(s) recorded",
            violation_count,
            "0",
        )
    )
    return gates
