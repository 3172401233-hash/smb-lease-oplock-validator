import unittest

from smbfailover.limits import BoundedCache, BoundedQueue, BoundedRegistry, Limit


class TestBoundedRegistry(unittest.TestCase):
    def test_entry_cap_is_hard(self):
        registry = BoundedRegistry("leases", Limit(max_entries=2, record_bytes=0))
        self.assertTrue(registry.admit("a").ok)
        self.assertTrue(registry.admit("b").ok)
        denied = registry.admit("c")
        self.assertFalse(denied.ok)
        self.assertEqual(denied.reason, "entries_full")
        self.assertEqual(len(registry), 2)
        self.assertEqual(registry.snapshot()["peak_entries"], 2)
        self.assertEqual(registry.rejections, 1)

    def test_byte_cap_is_hard(self):
        registry = BoundedRegistry("durable", Limit(max_bytes=500, record_bytes=0))
        self.assertTrue(registry.admit("a", payload_bytes=300).ok)
        denied = registry.admit("b", payload_bytes=300)
        self.assertFalse(denied.ok)
        self.assertEqual(denied.reason, "bytes_full")
        self.assertEqual(registry.current_bytes, 300)

    def test_admit_is_idempotent_for_existing_key(self):
        registry = BoundedRegistry("breaks", Limit(max_entries=1, record_bytes=0))
        self.assertTrue(registry.admit("a").ok)
        again = registry.admit("a")
        self.assertTrue(again.ok)
        self.assertTrue(again.existed)
        self.assertEqual(len(registry), 1)

    def test_remove_frees_capacity(self):
        registry = BoundedRegistry("locks", Limit(max_entries=1, record_bytes=0))
        registry.admit("a")
        self.assertFalse(registry.admit("b").ok)
        self.assertTrue(registry.remove("a"))
        self.assertTrue(registry.admit("b").ok)
        self.assertFalse(registry.remove("missing"))


class TestBoundedQueue(unittest.TestCase):
    def test_fifo_and_cap(self):
        queue = BoundedQueue("reconnect", max_entries=2)
        self.assertTrue(queue.enqueue("r1", {"id": "r1"}).ok)
        self.assertTrue(queue.enqueue("r2", {"id": "r2"}).ok)
        denied = queue.enqueue("r3", {"id": "r3"})
        self.assertFalse(denied.ok)
        self.assertEqual(denied.reason, "entries_full")
        self.assertEqual(queue.dequeue()[0], "r1")
        self.assertEqual(queue.dequeue()[0], "r2")
        self.assertIsNone(queue.dequeue())
        self.assertEqual(queue.snapshot()["peak_depth"], 2)
        self.assertEqual(queue.rejections, 1)


class TestBoundedCache(unittest.TestCase):
    def test_lru_evicts_clean_victim(self):
        cache = BoundedCache("cache", Limit(max_entries=2, record_bytes=0))
        cache.put("a", {"clean_bytes": 10, "dirty_bytes": 0})
        cache.put("b", {"clean_bytes": 10, "dirty_bytes": 0})
        cache.get("a")  # touch a -> b is LRU
        admission = cache.put("c", {"clean_bytes": 10, "dirty_bytes": 0})
        self.assertTrue(admission.ok)
        self.assertNotIn("b", cache)
        self.assertIn("a", cache)
        self.assertIn("c", cache)
        self.assertEqual(cache.evictions, 1)

    def test_byte_cap_evicts_clean(self):
        cache = BoundedCache("cache", Limit(max_entries=10, max_bytes=300, record_bytes=0))
        cache.put("a", {"clean_bytes": 200, "dirty_bytes": 0})
        cache.put("b", {"clean_bytes": 200, "dirty_bytes": 0})
        self.assertIn("b", cache)
        self.assertNotIn("a", cache)
        self.assertLessEqual(cache.current_bytes, 300)

    def test_dirty_entry_is_pinned_and_rejects(self):
        cache = BoundedCache("cache", Limit(max_entries=2, max_bytes=1000, record_bytes=0))
        cache.put("dirty", {"clean_bytes": 0, "dirty_bytes": 800})
        denied = cache.put("clean", {"clean_bytes": 800, "dirty_bytes": 0})
        self.assertFalse(denied.ok)
        self.assertEqual(denied.reason, "cache_pinned_dirty")
        self.assertIn("dirty", cache)

    def test_update_reaccounts_bytes(self):
        cache = BoundedCache("cache", Limit(max_entries=10, max_bytes=1000, record_bytes=0))
        cache.put("a", {"clean_bytes": 100, "dirty_bytes": 0})
        cache.put("a", {"clean_bytes": 300, "dirty_bytes": 0})
        self.assertEqual(cache.current_bytes, 300)
        self.assertEqual(len(cache), 1)


if __name__ == "__main__":
    unittest.main()
