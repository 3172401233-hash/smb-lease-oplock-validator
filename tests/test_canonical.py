import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from smbfailover.engine import FailoverEngine, run_scenario
from smbfailover.model import load_scenario

REPO_ROOT = Path(__file__).resolve().parents[1]
CANONICAL = REPO_ROOT / "scenarios" / "canonical_failover.json"

PROMPT_FAILURE_CODES = {
    "COMMIT_ON_FENCED_NODE",
    "COMMIT_BEFORE_BREAK_COMPLETE",
    "DURABLE_HANDLE_FOREIGN_CLIENT",
    "DIRECTORY_LEASE_STALE_VIEW",
    "RENAME_BEFORE_DIRECTORY_BREAK",
    "RANGE_LOCK_CONFLICT",
    "DUAL_WRITE_AUTHORITY",
}


class TestCanonicalScenario(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenario = load_scenario(CANONICAL)
        cls.report = run_scenario(cls.scenario)
        cls.permissive = FailoverEngine(cls.scenario, policy="permissive").run()

    def test_strict_report_is_pass_without_violations(self):
        self.assertEqual(self.report.verdict, "PASS")
        self.assertTrue(self.report.ok)
        self.assertEqual(self.report.violations, [])

    def test_failover_deadline_met(self):
        metrics = self.report.metrics
        self.assertIsNotNone(metrics["recovery_time_ms"])
        self.assertLessEqual(metrics["recovery_time_ms"], 10000)
        self.assertLessEqual(metrics["rto_migration_ms"], 10000)

    def test_slo_gates_meet_task_thresholds(self):
        gates = {gate["id"]: gate for gate in self.report.slo_checks}
        for gate_id in (
            "slo-failover-deadline",
            "slo-throughput",
            "slo-p99",
            "slo-unaffected",
            "invariants-clean",
        ):
            self.assertIn(gate_id, gates)
            self.assertTrue(gates[gate_id]["pass"], msg=f"{gate_id}: {gates[gate_id]['detail']}")
        self.assertGreaterEqual(self.report.load["throughput_ratio"], 0.75)
        self.assertLessEqual(self.report.load["p99_ratio"], 1.20)

    def test_unaffected_workload_has_zero_failures(self):
        gate = next(g for g in self.report.slo_checks if g["id"] == "slo-unaffected")
        self.assertEqual(gate["actual"]["failures"], 0)

    def test_three_attack_classes_are_blocked(self):
        codes = {item["code"] for item in self.report.blocked}
        self.assertIn("REJECT_FENCED_NODE", codes)
        self.assertIn("BLOCK_COMMIT_BREAK_PENDING", codes)
        self.assertIn("DENY_DURABLE_IDENTITY", codes)

    def test_causal_ordering_in_trace(self):
        trace = self.report.trace
        times = {record["type"]: record["t"] for record in trace}
        rename_request = next(r for r in trace if r["type"] == "rename_waiting_breaks")
        rename_commit = next(r for r in trace if r.get("code") == "RENAME_COMMITTED")
        self.assertEqual(rename_request["t"], 2200)
        self.assertGreaterEqual(rename_commit["t"], 2420)
        self.assertLess(rename_commit["t"], 10000)
        restored = [r for r in trace if r.get("code") == "DURABLE_HANDLE_RESTORED"]
        restored_ids = {r["durable"] for r in restored}
        self.assertIn("DH-1001", restored_ids)
        self.assertIn("DH-1002", restored_ids)
        self.assertIn("DH-3001", restored_ids)
        lock_grant = next(r for r in trace if r.get("code") == "RANGE_LOCK_GRANTED" and r.get("lock") == "LOCK-3")
        self.assertEqual(lock_grant["t"], 2900)
        flush = [r for r in trace if r.get("code") == "DIRTY_CACHE_FLUSHED"]
        self.assertTrue(any(r["target"] == "f1" and r["bytes"] == 12288 for r in flush))
        self.assertTrue(any(r["target"] == "f2" and r["bytes"] == 2048 for r in flush))

    def test_memory_peaks_within_configured_caps(self):
        for name, snapshot in self.report.memory.items():
            if snapshot.get("max_entries") is not None:
                self.assertLessEqual(snapshot["peak_entries"], snapshot["max_entries"], name)
            if snapshot.get("max_bytes") is not None:
                self.assertLessEqual(snapshot["peak_bytes"], snapshot["max_bytes"], name)
            self.assertEqual(snapshot.get("rejections", 0), 0, name)

    def test_permissive_reproduces_every_prompt_failure_class(self):
        codes = set(self.permissive.violation_counts)
        missing = PROMPT_FAILURE_CODES - codes
        self.assertEqual(missing, set(), msg=f"missing violation codes: {missing}")
        self.assertEqual(self.permissive.verdict, "FAIL")

    def test_report_is_json_serializable(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump(self.report.to_dict(), handle, ensure_ascii=False)
            path = handle.name
        with open(path, encoding="utf-8") as handle:
            loaded = json.load(handle)
        self.assertEqual(loaded["name"], self.report.scenario_name)
        self.assertEqual(loaded["verdict"], "PASS")


class TestCli(unittest.TestCase):
    def test_cli_run_canonical_exits_zero_and_writes_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "report.json"
            trace_path = Path(tmp) / "trace.jsonl"
            result = subprocess.run(
                [sys.executable, "-m", "smbfailover", "run", str(CANONICAL),
                 "--report", str(report_path), "--trace", str(trace_path)],
                cwd=REPO_ROOT, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr + result.stdout)
            self.assertIn("Verdict  : PASS", result.stdout)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["verdict"], "PASS")
            lines = trace_path.read_text(encoding="utf-8").strip().splitlines()
            self.assertGreater(len(lines), 30)
            for line in lines:
                json.loads(line)

    def test_cli_permissive_exits_nonzero(self):
        result = subprocess.run(
            [sys.executable, "-m", "smbfailover", str(CANONICAL), "--policy", "permissive"],
            cwd=REPO_ROOT, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("Verdict  : FAIL", result.stdout)

    def test_cli_missing_scenario_exits_two(self):
        result = subprocess.run(
            [sys.executable, "-m", "smbfailover"],
            cwd=REPO_ROOT, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
