import unittest

from smbfailover.authority import InvariantMonitor, regions_overlap
from smbfailover.model import (
    V_DIR_STALE,
    V_DIR_ORDER,
    V_DUAL_WRITER,
    V_DURABLE_FOREIGN,
    V_DURABLE_STATE,
    V_LOCK_CONFLICT,
    V_CAP_BREACH,
)


class TestRegionOverlap(unittest.TestCase):
    def test_half_open_ranges(self):
        self.assertFalse(regions_overlap((0, 4096), (4096, 4096)))
        self.assertTrue(regions_overlap((0, 4096), (1024, 2048)))
        self.assertTrue(regions_overlap((100, 10), (0, 105)))

    def test_whole_file_covers_everything(self):
        self.assertTrue(regions_overlap((0, None), (10_000, 100)))
        self.assertTrue(regions_overlap((5, 10), (0, None)))


class TestInvariantMonitor(unittest.TestCase):
    def test_different_clients_overlapping_authority_is_dual_writer(self):
        monitor = InvariantMonitor()
        monitor.grant_writer(1000, "f1", "c1", 1, (0, None), "node-a", 1, "lease")
        violation = monitor.grant_writer(2000, "f1", "c2", 2, (0, 8192), "node-b", 2, "lock")
        self.assertIsNotNone(violation)
        self.assertEqual(violation["code"], V_DUAL_WRITER)
        self.assertTrue(monitor.has_code(V_DUAL_WRITER))

    def test_same_client_lease_and_lock_coexist(self):
        monitor = InvariantMonitor()
        monitor.grant_writer(0, "f1", "c1", 1, (0, None), "node-a", 1, "lease")
        violation = monitor.grant_writer(0, "f1", "c1", 2, (0, 4096), "node-a", 1, "lock")
        self.assertIsNone(violation)

    def test_release_allows_transfer(self):
        monitor = InvariantMonitor()
        monitor.grant_writer(0, "f1", "c1", 1, (0, None), "node-a", 1, "lease")
        monitor.release_writer("f1", "c1", 1)
        violation = monitor.grant_writer(2000, "f1", "c2", 2, (0, None), "node-b", 2, "lease")
        self.assertIsNone(violation)

    def test_foreign_durable_identity_flagged(self):
        monitor = InvariantMonitor()
        monitor.check_durable_identity(
            1500, durable_id="DH-1", presented_guid="guid-intruder",
            record_guid="guid-c1", accepted_as_original=True,
        )
        self.assertTrue(monitor.has_code(V_DURABLE_FOREIGN))

    def test_matching_durable_identity_is_clean(self):
        monitor = InvariantMonitor()
        monitor.check_durable_identity(
            1500, durable_id="DH-1", presented_guid="guid-c1",
            record_guid="guid-c1", accepted_as_original=True,
            restored_version=7, expected_version=7,
        )
        self.assertEqual(monitor.violations, [])

    def test_durable_state_mismatch_flagged(self):
        monitor = InvariantMonitor()
        monitor.check_durable_identity(
            1500, durable_id="DH-1", presented_guid="guid-c1",
            record_guid="guid-c1", accepted_as_original=True,
            restored_version=9, expected_version=7,
        )
        self.assertTrue(monitor.has_code(V_DURABLE_STATE))

    def test_directory_stale_view_and_order(self):
        monitor = InvariantMonitor()
        monitor.check_directory_view(
            2200, directory="d1", holder="c1", cached_version=3,
            authoritative_version=4, lease_effective=True,
            break_was_settled_before_mutation=False,
        )
        codes = monitor.codes
        self.assertIn(V_DIR_ORDER, codes)
        self.assertIn(V_DIR_STALE, codes)

    def test_directory_fresh_after_break_is_clean(self):
        monitor = InvariantMonitor()
        monitor.check_directory_view(
            2420, directory="d1", holder="", cached_version=3,
            authoritative_version=4, lease_effective=False,
            break_was_settled_before_mutation=True,
        )
        self.assertEqual(monitor.violations, [])

    def test_lock_conflict_detection(self):
        monitor = InvariantMonitor()
        conflicts = monitor.check_lock_grant(
            2600, target="f1", lock_id="L2", client="c2", region=(0, 8192),
            exclusive=True,
            active_locks=[{"id": "L1", "offset": 0, "length": 4096, "exclusive": True}],
        )
        self.assertEqual([item["id"] for item in conflicts], ["L1"])
        self.assertTrue(monitor.has_code(V_LOCK_CONFLICT))

    def test_memory_snapshot_breach_flagged(self):
        monitor = InvariantMonitor()
        monitor.check_memory_snapshot(
            {"name": "leases", "max_entries": 2, "max_bytes": None,
             "peak_entries": 3, "peak_bytes": 0}
        )
        self.assertTrue(monitor.has_code(V_CAP_BREACH))


if __name__ == "__main__":
    unittest.main()
