import unittest
from pathlib import Path

from smbfailover.engine import FailoverEngine
from smbfailover.model import Scenario, ScenarioError, load_scenario

REPO_ROOT = Path(__file__).resolve().parents[1]


def run_dict(data, policy="strict"):
    engine = FailoverEngine(Scenario.from_dict(data), policy=policy)
    report = engine.run()
    return engine, report


def scenario_data(events, initial=None, config=None, workload=None):
    return {
        "name": "unit-scenario",
        "seed": 1234,
        "config": config or {"policy": "strict"},
        "initial": initial
        or {
            "nodes": [
                {"id": "node-a", "epoch": 1, "role": "active"},
                {"id": "node-b", "epoch": 0, "role": "standby"},
            ],
            "clients": [
                {"id": "c1", "guid": "guid-c1", "connection_node": "node-a"},
                {"id": "c2", "guid": "guid-c2", "connection_node": "node-b"},
            ],
            "files": [{"inode": "f1", "key": "share/f.txt", "kind": "file",
                       "size": 65536, "version": 1}],
            "leases": [],
            "oplacks": [],
            "durable_handles": [],
            "locks": [],
            "caches": [],
        },
        "events": events,
        **({"workload": workload} if workload else {}),
    }


class TestFencingAndCommitGate(unittest.TestCase):
    def test_commit_via_fenced_old_node_is_rejected(self):
        initial = {
            "nodes": [
                {"id": "node-a", "epoch": 1, "role": "active"},
                {"id": "node-b", "epoch": 0, "role": "standby"},
            ],
            "clients": [{"id": "c1", "guid": "guid-c1", "connection_node": "node-a"}],
            "files": [{"inode": "f1", "key": "share/f.txt", "kind": "file",
                       "size": 65536, "version": 1}],
            "leases": [{"id": "L1", "target": "f1", "holder": "c1", "state": "RWH",
                        "kind": "file", "node": "node-a"}],
        }
        events = [
            {"t": 1000, "type": "failover", "node": "node-a", "new_node": "node-b"},
            {"t": 1200, "type": "commit", "client": "c1", "target": "f1",
             "node": "node-a", "offset": 0, "length": 4096, "bytes": 4096},
        ]
        engine, report = run_dict(scenario_data(events, initial=initial))
        codes = [item["code"] for item in report.blocked]
        self.assertIn("REJECT_FENCED_NODE", codes)
        self.assertEqual(report.violations, [])
        self.assertEqual(report.metrics["commits_applied"], 0)
        self.assertEqual(engine.files["f1"]["version"], 1)

    def test_commit_during_break_pending_is_blocked_then_lock_granted(self):
        initial = {
            "nodes": [
                {"id": "node-a", "epoch": 1, "role": "active"},
                {"id": "node-b", "epoch": 0, "role": "standby"},
            ],
            "clients": [
                {"id": "c1", "guid": "guid-c1", "connection_node": "node-a"},
                {"id": "c2", "guid": "guid-c2", "connection_node": "node-b"},
            ],
            "files": [{"inode": "f1", "key": "share/f.txt", "kind": "file",
                       "size": 65536, "version": 1}],
            "leases": [{"id": "L-F1", "target": "f1", "holder": "c1", "state": "RWH",
                         "kind": "file", "node": "node-a"}],
            "locks": [{"id": "LK-1", "target": "f1", "client": "c1",
                       "offset": 0, "length": 4096, "exclusive": True}],
        }
        events = [
            {"t": 1000, "type": "failover", "node": "node-a", "new_node": "node-b"},
            {"t": 2000, "type": "lock_request", "client": "c2", "target": "f1",
             "offset": 0, "length": 8192, "exclusive": True, "lock_id": "LK-2",
             "blocking_ms": 5000, "node": "node-b"},
            {"t": 2100, "type": "commit", "client": "c1", "target": "f1",
             "node": "node-b", "offset": 4096, "length": 4096, "bytes": 4096},
            {"t": 2500, "type": "break_ack", "break_id": "BR-LEASE-W-f1", "new_state": "R"},
            {"t": 2600, "type": "lock_release", "lock_id": "LK-1"},
        ]
        engine, report = run_dict(scenario_data(events, initial=initial))
        codes = [item["code"] for item in report.blocked]
        self.assertIn("BLOCK_COMMIT_BREAK_PENDING", codes)
        self.assertEqual(report.violations, [])
        grants = [r for r in report.trace if r.get("code") == "RANGE_LOCK_GRANTED"]
        self.assertEqual(len(grants), 1)
        self.assertEqual(grants[0]["lock"], "LK-2")
        self.assertEqual(grants[0]["t"], 2600)
        self.assertEqual(report.metrics["lock_wait_latencies_ms"], [600.0])
        self.assertEqual(engine.leases.get("L-F1")["state"], "R")

    def test_permissive_policy_flags_break_commit_and_lock_conflict(self):
        initial = {
            "nodes": [
                {"id": "node-a", "epoch": 1, "role": "active"},
                {"id": "node-b", "epoch": 0, "role": "standby"},
            ],
            "clients": [
                {"id": "c1", "guid": "guid-c1", "connection_node": "node-a"},
                {"id": "c2", "guid": "guid-c2", "connection_node": "node-b"},
            ],
            "files": [{"inode": "f1", "key": "share/f.txt", "kind": "file",
                       "size": 65536, "version": 1}],
            "leases": [{"id": "L-F1", "target": "f1", "holder": "c1", "state": "RWH",
                         "kind": "file", "node": "node-a"}],
            "locks": [{"id": "LK-1", "target": "f1", "client": "c1",
                       "offset": 0, "length": 4096, "exclusive": True}],
        }
        events = [
            {"t": 1000, "type": "failover", "node": "node-a", "new_node": "node-b"},
            {"t": 2000, "type": "lock_request", "client": "c2", "target": "f1",
             "offset": 0, "length": 8192, "exclusive": True, "lock_id": "LK-2",
             "node": "node-b"},
            {"t": 2100, "type": "commit", "client": "c1", "target": "f1",
             "node": "node-b", "offset": 4096, "length": 4096, "bytes": 4096},
        ]
        _engine, report = run_dict(scenario_data(events, initial=initial), policy="permissive")
        codes = set(report.violation_counts)
        self.assertIn("COMMIT_BEFORE_BREAK_COMPLETE", codes)
        self.assertIn("RANGE_LOCK_CONFLICT", codes)
        self.assertIn("DUAL_WRITE_AUTHORITY", codes)
        self.assertEqual(report.verdict, "FAIL")


class TestDurableHandles(unittest.TestCase):
    def _initial(self, kind="PERSISTENT_V2", guid="guid-c1"):
        return {
            "nodes": [
                {"id": "node-a", "epoch": 1, "role": "active"},
                {"id": "node-b", "epoch": 0, "role": "standby"},
            ],
            "clients": [
                {"id": "c1", "guid": "guid-c1", "connection_node": "node-a"},
                {"id": "c2", "guid": "guid-c2", "connection_node": "node-b"},
            ],
            "files": [{"inode": "f1", "key": "share/f.txt", "kind": "file",
                       "size": 4096, "version": 3}],
            "durable_handles": [
                {"id": "DH-1", "client": "c1", "client_guid": guid,
                 "create_guid": "cg-1", "target": "f1", "kind": kind,
                 "state_version": 3, "node": "node-a"},
            ],
        }

    def test_matching_identity_restores_original_state(self):
        events = [
            {"t": 1000, "type": "failover", "node": "node-a", "new_node": "node-b"},
            {"t": 1500, "type": "reconnect", "client": "c1", "client_guid": "guid-c1",
             "create_guid": "cg-1", "durable": "DH-1"},
        ]
        engine, report = run_dict(scenario_data(events, initial=self._initial()))
        restored = [r for r in report.recoveries if r["code"] == "DURABLE_HANDLE_RESTORED"]
        self.assertEqual(len(restored), 1)
        self.assertEqual(restored[0]["restored_version"], 3)
        self.assertEqual(restored[0]["expected_version"], 3)
        self.assertEqual(engine.durables.get("DH-1")["status"], "RECONNECTED")
        self.assertEqual(report.violations, [])

    def test_foreign_client_guid_is_denied_and_no_new_handle(self):
        events = [
            {"t": 1000, "type": "failover", "node": "node-a", "new_node": "node-b"},
            {"t": 1500, "type": "reconnect", "client": "c2", "client_guid": "guid-other",
             "create_guid": "cg-other", "durable": "DH-1"},
        ]
        engine, report = run_dict(scenario_data(events, initial=self._initial()))
        codes = [item["code"] for item in report.blocked]
        self.assertIn("DENY_DURABLE_IDENTITY", codes)
        self.assertEqual(len(engine.durables), 1)
        self.assertEqual(engine.durables.get("DH-1")["client_guid"], "guid-c1")
        self.assertEqual(report.violations, [])

    def test_unknown_durable_is_denied(self):
        events = [
            {"t": 1000, "type": "failover", "node": "node-a", "new_node": "node-b"},
            {"t": 1500, "type": "reconnect", "client": "c1", "client_guid": "guid-c1",
             "durable": "DH-MISSING"},
        ]
        _engine, report = run_dict(scenario_data(events, initial=self._initial()))
        self.assertIn("DENY_DURABLE_IDENTITY", [b["code"] for b in report.blocked])

    def test_non_persistent_durable_cannot_migrate_nodes(self):
        events = [
            {"t": 1000, "type": "failover", "node": "node-a", "new_node": "node-b"},
            {"t": 1500, "type": "reconnect", "client": "c1", "client_guid": "guid-c1",
             "durable": "DH-1"},
        ]
        engine, report = run_dict(scenario_data(events, initial=self._initial(kind="DURABLE_V1")))
        self.assertIn("DENY_DURABLE_NOT_PERSISTENT", [b["code"] for b in report.blocked])
        self.assertEqual(engine.durables.get("DH-1")["status"], "LOST_ON_FAILOVER")
        self.assertTrue(any(r["type"] == "durable_not_migratable" for r in report.trace))


class TestDirectoryLeaseAndRename(unittest.TestCase):
    def _initial(self):
        return {
            "nodes": [
                {"id": "node-a", "epoch": 1, "role": "active"},
                {"id": "node-b", "epoch": 0, "role": "standby"},
            ],
            "clients": [
                {"id": "c1", "guid": "guid-c1", "connection_node": "node-a"},
                {"id": "c2", "guid": "guid-c2", "connection_node": "node-b"},
            ],
            "files": [
                {"inode": "f1", "key": "share/hot/report.doc", "kind": "file",
                 "size": 100, "version": 2},
                {"inode": "d1", "key": "share/hot/", "kind": "directory",
                 "version": 2, "children": ["report.doc"]},
            ],
            "leases": [
                {"id": "L-F1", "target": "f1", "holder": "c1", "state": "RWH",
                 "kind": "file", "node": "node-a"},
                {"id": "L-D1", "target": "d1", "holder": "c1", "state": "RH",
                 "kind": "directory", "node": "node-a"},
            ],
            "caches": [
                {"client": "c1", "target": "d1", "kind": "directory", "dir_version": 2,
                 "children": ["report.doc"]},
            ],
        }

    def test_rename_waits_for_directory_and_handle_breaks(self):
        events = [
            {"t": 1000, "type": "failover", "node": "node-a", "new_node": "node-b"},
            {"t": 2000, "type": "rename", "client": "c2",
             "src": "share/hot/report.doc", "dst": "share/hot/report-final.doc"},
            {"t": 2300, "type": "break_ack", "break_id": "BR-DIR-d1", "new_state": "NONE"},
            {"t": 2400, "type": "break_ack", "break_id": "BR-LEASE-H-f1", "new_state": "RW"},
        ]
        engine, report = run_dict(scenario_data(events, initial=self._initial()))
        renames = [r for r in report.recoveries if r["code"] == "RENAME_COMMITTED"]
        self.assertEqual(len(renames), 1)
        self.assertEqual(renames[0]["t"], 2400)
        self.assertEqual(renames[0]["dir_version"], 3)
        self.assertEqual(report.violations, [])
        self.assertEqual(engine.path_index["share/hot/report-final.doc"], "f1")
        self.assertNotIn("share/hot/report.doc", engine.path_index)
        self.assertFalse(engine.caches.get(("c1", "d1"))["valid"])

    def test_permissive_rename_hides_child_change_from_directory_lease(self):
        events = [
            {"t": 1000, "type": "failover", "node": "node-a", "new_node": "node-b"},
            {"t": 2000, "type": "rename", "client": "c2",
             "src": "share/hot/report.doc", "dst": "share/hot/report-final.doc"},
        ]
        _engine, report = run_dict(
            scenario_data(events, initial=self._initial()), policy="permissive"
        )
        codes = set(report.violation_counts)
        self.assertIn("RENAME_BEFORE_DIRECTORY_BREAK", codes)
        self.assertIn("DIRECTORY_LEASE_STALE_VIEW", codes)
        rename = [r for r in report.recoveries if r["code"] == "RENAME_COMMITTED"][0]
        self.assertEqual(rename["t"], 2000)


class TestLocksAndCaps(unittest.TestCase):
    def test_blocking_lock_times_out(self):
        initial = {
            "nodes": [
                {"id": "node-a", "epoch": 1, "role": "active"},
                {"id": "node-b", "epoch": 0, "role": "standby"},
            ],
            "clients": [
                {"id": "c1", "guid": "guid-c1", "connection_node": "node-a"},
                {"id": "c2", "guid": "guid-c2", "connection_node": "node-b"},
            ],
            "files": [{"inode": "f1", "key": "share/f.txt", "kind": "file",
                       "size": 4096, "version": 1}],
            "locks": [{"id": "LK-1", "target": "f1", "client": "c1",
                        "offset": 0, "length": 100, "exclusive": True}],
        }
        events = [
            {"t": 1000, "type": "failover", "node": "node-a", "new_node": "node-b"},
            {"t": 2000, "type": "lock_request", "client": "c2", "target": "f1",
             "offset": 0, "length": 100, "exclusive": True, "lock_id": "LK-2",
             "blocking_ms": 200, "node": "node-b"},
        ]
        engine, report = run_dict(scenario_data(events, initial=initial))
        self.assertIn("LOCK_WAIT_TIMEOUT", [b["code"] for b in report.blocked])
        self.assertNotIn("LK-2", engine.locks)
        self.assertEqual(len(engine.locks), 1)

    def test_engine_enforces_lease_cap_with_backpressure(self):
        initial = {
            "nodes": [
                {"id": "node-a", "epoch": 1, "role": "active"},
                {"id": "node-b", "epoch": 0, "role": "standby"},
            ],
            "clients": [{"id": "c1", "guid": "guid-c1", "connection_node": "node-a"}],
            "files": [{"inode": "f1", "key": "share/f.txt", "kind": "file",
                       "size": 4096, "version": 1}],
            "leases": [{"id": "L-1", "target": "f1", "holder": "c1", "state": "R",
                        "kind": "file", "node": "node-a"}],
        }
        config = {"policy": "strict", "limits": {"leases": {"max_entries": 1}}}
        events = [
            {"t": 50, "type": "failover", "node": "node-a", "new_node": "node-b"},
            {"t": 100, "type": "open", "client": "c1", "target": "f1",
             "lease": "R", "lease_id": "L-2", "node": "node-b"},
        ]
        _engine, report = run_dict(scenario_data(events, initial=initial, config=config))
        self.assertIn("DENY_MEMORY_CAP", [b["code"] for b in report.blocked])
        self.assertEqual(report.memory["leases"]["rejections"], 1)
        self.assertEqual(report.violations, [])
        self.assertEqual(report.verdict, "PASS")

    def test_reconnect_queue_cap(self):
        initial = {
            "nodes": [
                {"id": "node-a", "epoch": 1, "role": "active"},
                {"id": "node-b", "epoch": 0, "role": "standby"},
            ],
            "clients": [{"id": "c1", "guid": "guid-c1", "connection_node": "node-a"}],
            "files": [{"inode": "f1", "key": "share/f.txt", "kind": "file",
                       "size": 4096, "version": 1}],
            "durable_handles": [
                {"id": "DH-1", "client": "c1", "client_guid": "guid-c1",
                 "create_guid": "cg-1", "target": "f1", "kind": "PERSISTENT_V2",
                 "state_version": 1, "node": "node-a"},
                {"id": "DH-2", "client": "c1", "client_guid": "guid-c1",
                 "create_guid": "cg-2", "target": "f1", "kind": "PERSISTENT_V2",
                 "state_version": 1, "node": "node-a"},
            ],
        }
        config = {"policy": "strict", "migration_base_ms": 50000,
                  "limits": {"reconnect_queue": {"max_entries": 1}}}
        events = [
            {"t": 1000, "type": "failover", "node": "node-a", "new_node": "node-b"},
            {"t": 1100, "type": "reconnect", "client": "c1", "client_guid": "guid-c1",
             "create_guid": "cg-1", "durable": "DH-1"},
            {"t": 1200, "type": "reconnect", "client": "c1", "client_guid": "guid-c1",
             "create_guid": "cg-2", "durable": "DH-2"},
        ]
        engine, report = run_dict(scenario_data(events, initial=initial, config=config))
        self.assertIn("DENY_RECONNECT_QUEUE_FULL", [b["code"] for b in report.blocked])
        self.assertEqual(engine.queue.snapshot()["rejections"], 1)
        self.assertEqual(engine.queue.snapshot()["peak_depth"], 1)

    def test_memory_pressure_scenario_runs_without_violations(self):
        scenario = load_scenario(REPO_ROOT / "scenarios" / "memory_pressure.json")
        engine = FailoverEngine(scenario)
        report = engine.run()
        self.assertEqual(report.violations, [])
        self.assertEqual(report.verdict, "PASS")
        rejections = report.metrics["admission_rejections"]
        self.assertGreater(sum(rejections.values()), 0)
        for name, snapshot in report.memory.items():
            cap = snapshot["max_entries"]
            if cap is not None:
                self.assertLessEqual(snapshot["peak_entries"], cap)


class TestScenarioValidation(unittest.TestCase):
    def test_unknown_event_type_rejected(self):
        with self.assertRaises(ScenarioError):
            Scenario.from_dict({"events": [{"t": 1, "type": "bogus"}]})

    def test_missing_timestamp_rejected(self):
        with self.assertRaises(ScenarioError):
            Scenario.from_dict({"events": [{"type": "read"}]})

    def test_canonical_scenario_loads(self):
        scenario = load_scenario(REPO_ROOT / "scenarios" / "canonical_failover.json")
        self.assertEqual(scenario.name, "canonical-smb-transparent-failover")
        self.assertIsNotNone(scenario.workload)
        self.assertGreaterEqual(len(scenario.events), 20)


if __name__ == "__main__":
    unittest.main()
