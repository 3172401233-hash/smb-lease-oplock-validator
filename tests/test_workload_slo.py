import unittest

from smbfailover.model import EngineConfig, WorkloadSpec
from smbfailover.slo import evaluate_slo
from smbfailover.workload import (
    LoadSample,
    RunResult,
    generate_load_requests,
    percentile,
    run_load,
)


def make_run(throughput, p99, samples=None, mode="test"):
    samples = samples or []
    return RunResult(
        mode=mode, samples=samples, request_count=len(samples) or 100,
        completed=len(samples) or 100, throughput_ops_s=throughput,
        p50_ms=p99 * 0.5, p99_ms=p99, max_latency_ms=p99 * 1.2, span_ms=10000,
    )


class TestWorkloadGeneration(unittest.TestCase):
    def test_counts_and_order_are_deterministic(self):
        spec = WorkloadSpec(
            duration_ms=10000, seed=42,
            streams=[{"client": "c1", "target": "f1", "rate_ops_s": 100,
                      "write_fraction": 0.5, "avg_bytes": 512}],
        )
        first = generate_load_requests(spec)
        second = generate_load_requests(spec)
        self.assertEqual(len(first), 1000)
        self.assertEqual([r.t for r in first], sorted(r.t for r in first))
        self.assertEqual([r.base_ms for r in first], [r.base_ms for r in second])
        self.assertTrue(all(r.client == "c1" and r.target == "f1" for r in first))

    def test_cache_backed_stream_uses_local_cost(self):
        spec = WorkloadSpec(
            duration_ms=1000, seed=1,
            streams=[{"client": "c1", "target": "f1", "rate_ops_s": 10,
                      "cache_backed": True}],
        )
        requests = generate_load_requests(spec, {"cache_ms": 0.05})
        self.assertTrue(all(r.base_ms <= 0.1 for r in requests))

    def test_percentile_interpolation(self):
        self.assertEqual(percentile([1, 2, 3, 4], 0.0), 1)
        self.assertEqual(percentile([1, 2, 3, 4], 1.0), 4)
        self.assertAlmostEqual(percentile([1, 2, 3, 4], 0.5), 2.5)
        self.assertEqual(percentile([], 0.99), 0.0)

    def test_run_load_records_latencies(self):
        spec = WorkloadSpec(
            duration_ms=1000, seed=7,
            streams=[{"client": "c1", "target": "f1", "rate_ops_s": 50}],
        )
        requests = generate_load_requests(spec)
        result = run_load(requests, "baseline")
        self.assertEqual(result.completed, len(requests))
        self.assertGreater(result.p99_ms, 0)
        self.assertGreater(result.throughput_ops_s, 0)

    def test_wait_function_adds_delay(self):
        spec = WorkloadSpec(
            duration_ms=1000, seed=7,
            streams=[{"client": "c1", "target": "f1", "rate_ops_s": 10}],
        )
        requests = generate_load_requests(spec)
        delayed = run_load(requests, "failover", wait_fn=lambda req: 50)
        baseline = run_load(requests, "baseline")
        self.assertGreater(delayed.p99_ms, baseline.p99_ms + 40)


class TestSloGates(unittest.TestCase):
    def _samples_for_targets(self):
        return [
            LoadSample(seq=i, t=i * 10, client="c3", target="f3", op="read",
                       bytes=100, wait_ms=0, queue_ms=0, service_ms=1.0,
                       latency_ms=1.0 + (i % 3) * 0.1)
            for i in range(200)
        ]

    def test_all_gates_pass_for_good_run(self):
        config = EngineConfig()
        base = make_run(1000.0, 2.0, samples=self._samples_for_targets())
        fail = make_run(950.0, 2.2, samples=self._samples_for_targets())
        gates = evaluate_slo(
            baseline=base, failover=fail, recovery_time_ms=2500, config=config,
            unaffected_targets=["f3"], violation_count=0,
            capacity_snapshots=[{"name": "leases", "max_entries": 10,
                                 "max_bytes": None, "peak_entries": 3,
                                 "peak_bytes": 0, "rejections": 0}],
        )
        by_id = {gate.id: gate for gate in gates}
        self.assertTrue(by_id["slo-failover-deadline"].pass_ok)
        self.assertTrue(by_id["slo-throughput"].pass_ok)
        self.assertTrue(by_id["slo-p99"].pass_ok)
        self.assertTrue(by_id["slo-unaffected"].pass_ok)
        self.assertTrue(by_id["memory-leases"].pass_ok)
        self.assertTrue(by_id["invariants-clean"].pass_ok)

    def test_throughput_below_75_percent_fails(self):
        config = EngineConfig()
        base = make_run(1000.0, 2.0)
        fail = make_run(700.0, 2.0)  # ratio 0.70 < 0.75
        gates = evaluate_slo(
            baseline=base, failover=fail, recovery_time_ms=1000, config=config,
            violation_count=0,
        )
        gate = next(g for g in gates if g.id == "slo-throughput")
        self.assertFalse(gate.pass_ok)
        self.assertAlmostEqual(gate.actual, 0.7)

    def test_p99_growth_above_20_percent_fails(self):
        config = EngineConfig()
        base = make_run(1000.0, 2.0)
        fail = make_run(1000.0, 2.5)  # ratio 1.25
        gates = evaluate_slo(
            baseline=base, failover=fail, recovery_time_ms=1000, config=config,
            violation_count=0,
        )
        gate = next(g for g in gates if g.id == "slo-p99")
        self.assertFalse(gate.pass_ok)
        self.assertAlmostEqual(gate.actual, 1.25)

    def test_failover_deadline_breach_fails(self):
        config = EngineConfig()
        gates = evaluate_slo(
            baseline=None, failover=None, recovery_time_ms=11000, config=config,
            violation_count=0,
        )
        gate = next(g for g in gates if g.id == "slo-failover-deadline")
        self.assertFalse(gate.pass_ok)

    def test_violations_fail_invariants_gate(self):
        config = EngineConfig()
        gates = evaluate_slo(
            baseline=None, failover=None, recovery_time_ms=1000, config=config,
            violation_count=3,
        )
        gate = next(g for g in gates if g.id == "invariants-clean")
        self.assertFalse(gate.pass_ok)

    def test_memory_peak_over_cap_fails_gate(self):
        config = EngineConfig()
        gates = evaluate_slo(
            baseline=None, failover=None, recovery_time_ms=1000, config=config,
            violation_count=0,
            capacity_snapshots=[{"name": "cache_state", "max_entries": 4,
                                 "max_bytes": None, "peak_entries": 5,
                                 "peak_bytes": 0, "rejections": 0}],
        )
        gate = next(g for g in gates if g.id == "memory-cache_state")
        self.assertFalse(gate.pass_ok)


if __name__ == "__main__":
    unittest.main()
