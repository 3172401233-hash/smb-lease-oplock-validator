"""Hard memory caps for every state table in the failover validator.

The task requires real upper bounds for leases, pending break requests,
durable handles, the reconnect queue and client cache state. Every allocation
in the engine goes through :class:`BoundedRegistry` / :class:`BoundedCache`
so a cap can never be silently exceeded: authoritative tables reject the
admission (back-pressure) while the cache only evicts *clean* LRU entries
and pins dirty bytes.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple


@dataclass(frozen=True)
class Limit:
    max_entries: Optional[int] = None
    max_bytes: Optional[int] = None
    record_bytes: int = 128

    @classmethod
    def from_dict(cls, spec: Dict[str, Any]) -> "Limit":
        return cls(
            max_entries=spec.get("max_entries"),
            max_bytes=spec.get("max_bytes"),
            record_bytes=int(spec.get("record_bytes", 128)),
        )


@dataclass
class Admission:
    ok: bool
    reason: str
    key: str
    entries: int
    bytes_used: int
    existed: bool = False

    def as_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "reason": self.reason,
            "key": self.key,
            "entries": self.entries,
            "bytes": self.bytes_used,
            "existed": self.existed,
        }


class BoundedRegistry:
    """A keyed state table with simultaneous entry-count and byte caps."""

    def __init__(self, name: str, limit: Limit):
        self.name = name
        self.limit = limit
        self._items: "OrderedDict[str, Any]" = OrderedDict()
        self._bytes: Dict[str, int] = {}
        self.current_bytes = 0
        self.peak_entries = 0
        self.peak_bytes = 0
        self.admissions = 0
        self.rejections = 0
        self.rejection_reasons: Dict[str, int] = {}

    def _record_rejection(self, reason: str) -> None:
        self.rejections += 1
        self.rejection_reasons[reason] = self.rejection_reasons.get(reason, 0) + 1

    def admit(self, key: str, payload_bytes: int = 0) -> Admission:
        """Insert ``key`` if capacity allows; idempotent for existing keys."""
        if key in self._items:
            return Admission(True, "already_present", key, len(self._items), self.current_bytes, True)
        estimated = int(payload_bytes) + self.limit.record_bytes
        if self.limit.max_entries is not None and len(self._items) >= self.limit.max_entries:
            self._record_rejection("entries_full")
            return Admission(False, "entries_full", key, len(self._items), self.current_bytes)
        if self.limit.max_bytes is not None and self.current_bytes + estimated > self.limit.max_bytes:
            self._record_rejection("bytes_full")
            return Admission(False, "bytes_full", key, len(self._items), self.current_bytes)
        self._items[key] = None
        self._bytes[key] = estimated
        self.current_bytes += estimated
        self.admissions += 1
        self.peak_entries = max(self.peak_entries, len(self._items))
        self.peak_bytes = max(self.peak_bytes, self.current_bytes)
        return Admission(True, "ok", key, len(self._items), self.current_bytes)

    def put(self, key: str, value: Any, payload_bytes: int = 0) -> Admission:
        admission = self.admit(key, payload_bytes)
        if admission.ok and not admission.existed:
            self._items[key] = value
        elif admission.ok and admission.existed:
            self._items[key] = value
        return admission

    def get(self, key: str, default: Any = None) -> Any:
        return self._items.get(key, default)

    def __contains__(self, key: object) -> bool:
        return key in self._items

    def __len__(self) -> int:
        return len(self._items)

    def keys(self):
        return self._items.keys()

    def values(self):
        return self._items.values()

    def items(self):
        return self._items.items()

    def remove(self, key: str) -> bool:
        if key not in self._items:
            return False
        self.current_bytes -= self._bytes.pop(key)
        del self._items[key]
        return True

    def snapshot(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "max_entries": self.limit.max_entries,
            "max_bytes": self.limit.max_bytes,
            "entries": len(self._items),
            "bytes": self.current_bytes,
            "peak_entries": self.peak_entries,
            "peak_bytes": self.peak_bytes,
            "admissions": self.admissions,
            "rejections": self.rejections,
            "rejection_reasons": dict(self.rejection_reasons),
        }


class BoundedQueue:
    """FIFO queue with a hard entry cap (the reconnect queue)."""

    def __init__(self, name: str, max_entries: int, record_bytes: int = 256):
        self.name = name
        self.max_entries = max_entries
        self.record_bytes = record_bytes
        self._queue: "OrderedDict[str, Any]" = OrderedDict()
        self.peak_depth = 0
        self.enqueued = 0
        self.dequeued = 0
        self.rejections = 0

    def enqueue(self, key: str, value: Any) -> Admission:
        if key in self._queue:
            return Admission(True, "already_queued", key, len(self._queue), 0, True)
        if len(self._queue) >= self.max_entries:
            self.rejections += 1
            return Admission(False, "entries_full", key, len(self._queue), 0)
        self._queue[key] = value
        self.enqueued += 1
        self.peak_depth = max(self.peak_depth, len(self._queue))
        return Admission(True, "ok", key, len(self._queue), len(self._queue) * self.record_bytes)

    def dequeue(self) -> Optional[Tuple[str, Any]]:
        if not self._queue:
            return None
        key, value = self._queue.popitem(last=False)
        self.dequeued += 1
        return key, value

    def peek(self, key: str) -> Any:
        return self._queue.get(key)

    def __len__(self) -> int:
        return len(self._queue)

    def snapshot(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "max_entries": self.max_entries,
            "entries": len(self._queue),
            "peak_depth": self.peak_depth,
            "enqueued": self.enqueued,
            "dequeued": self.dequeued,
            "rejections": self.rejections,
        }


class BoundedCache:
    """LRU client-cache budget with entry and byte caps.

    Clean entries may be evicted under pressure. Entries carrying dirty
    (not-yet-flushed) bytes are pinned because evicting them would lose the
    client's pending modifications; if pinned bytes cannot fit the put is
    rejected so the caller applies back-pressure instead.
    """

    def __init__(self, name: str, limit: Limit):
        self.name = name
        self.limit = limit
        self._entries: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self.current_bytes = 0
        self.peak_entries = 0
        self.peak_bytes = 0
        self.hits = 0
        self.misses = 0
        self.evictions = 0
        self.rejections = 0
        self.rejection_reasons: Dict[str, int] = {}

    @staticmethod
    def entry_bytes(record: Dict[str, Any], record_overhead: int) -> int:
        return (
            record_overhead
            + int(record.get("clean_bytes", 0))
            + int(record.get("dirty_bytes", 0))
        )

    def _reject(self, reason: str) -> None:
        self.rejections += 1
        self.rejection_reasons[reason] = self.rejection_reasons.get(reason, 0) + 1

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        record = self._entries.get(key)
        if record is None:
            self.misses += 1
            return None
        self.hits += 1
        self._entries.move_to_end(key)
        return record

    def put(self, key: str, record: Dict[str, Any]) -> Admission:
        record_bytes = self.entry_bytes(record, self.limit.record_bytes)
        if key in self._entries:
            old = self._entries[key]
            old_bytes = self.entry_bytes(old, self.limit.record_bytes)
            self.current_bytes += record_bytes - old_bytes
            self._entries[key] = record
            self._entries.move_to_end(key)
            self.peak_bytes = max(self.peak_bytes, self.current_bytes)
            return Admission(True, "updated", key, len(self._entries), self.current_bytes, True)

        while True:
            too_many = (
                self.limit.max_entries is not None
                and len(self._entries) >= self.limit.max_entries
            )
            too_large = (
                self.limit.max_bytes is not None
                and self.current_bytes + record_bytes > self.limit.max_bytes
            )
            if not too_many and not too_large:
                break
            victim = None
            for candidate_key, candidate in self._entries.items():
                if int(candidate.get("dirty_bytes", 0)) == 0:
                    victim = candidate_key
                    break
            if victim is None:
                self._reject("cache_pinned_dirty")
                return Admission(False, "cache_pinned_dirty", key, len(self._entries), self.current_bytes)
            evicted = self._entries.pop(victim)
            self.current_bytes -= self.entry_bytes(evicted, self.limit.record_bytes)
            self.evictions += 1

        self._entries[key] = record
        self.current_bytes += record_bytes
        self.peak_entries = max(self.peak_entries, len(self._entries))
        self.peak_bytes = max(self.peak_bytes, self.current_bytes)
        return Admission(True, "ok", key, len(self._entries), self.current_bytes)

    def remove(self, key: str) -> bool:
        record = self._entries.pop(key, None)
        if record is None:
            return False
        self.current_bytes -= self.entry_bytes(record, self.limit.record_bytes)
        return True

    def __contains__(self, key: object) -> bool:
        return key in self._entries

    def __len__(self) -> int:
        return len(self._entries)

    def keys(self):
        return self._entries.keys()

    def snapshot(self) -> Dict[str, Any]:
        dirty_bytes = sum(int(r.get("dirty_bytes", 0)) for r in self._entries.values())
        return {
            "name": self.name,
            "max_entries": self.limit.max_entries,
            "max_bytes": self.limit.max_bytes,
            "entries": len(self._entries),
            "bytes": self.current_bytes,
            "dirty_bytes": dirty_bytes,
            "peak_entries": self.peak_entries,
            "peak_bytes": self.peak_bytes,
            "hits": self.hits,
            "misses": self.misses,
            "evictions": self.evictions,
            "rejections": self.rejections,
            "rejection_reasons": dict(self.rejection_reasons),
        }
