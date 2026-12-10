"""Domain constants, configuration and JSON scenario loading.

The model mirrors the SMB2 concepts exercised by the failover task without
implementing wire encoding:

* leases combine the ``R`` (read caching), ``H`` (handle caching) and
  ``W`` (write caching) capability bits (MS-SMB2 lease state);
* oplocks use the SMB2 oplock levels (``NONE`` / level-II shared ``READ``
  / ``EXCLUSIVE`` / ``BATCH``);
* durable handles are distinguished by durability scope: plain SMB 2.1
  durable handles survive a transport drop on the same node, durable v2 adds
  a client ``CreateGuid`` binding, and ``PERSISTENT_V2`` (the
  ``DHANDLE_REQUEST_PERSISTENT`` flag) is the only kind that can migrate to
  another cluster node;
* every mutation carries a cluster epoch so a fenced old node cannot commit.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

# -- lease capability bits -------------------------------------------------
LEASE_R = "R"  # read caching
LEASE_H = "H"  # handle caching
LEASE_W = "W"  # write caching

LEASE_STATES = ("NONE", "R", "RH", "RW", "RWH")


def lease_bits(state: str) -> int:
    """Return a bitmask of the R/H/W capabilities in a lease state."""
    bits = 0
    for index, char in enumerate(("R", "H", "W")):
        if char in (state or "").upper():
            bits |= 1 << index
    return bits


def lease_has(state: str, bit: str) -> bool:
    return bit in (state or "").upper()


def downgrade_lease(state: str, remove: str) -> str:
    """Remove one capability bit from a lease state (e.g. ``RWH`` -> ``RW``)."""
    remaining = "".join(ch for ch in ("R", "H", "W") if ch in (state or "").upper() and ch != remove)
    return remaining or "NONE"


# -- oplock levels (SMB2_OPLOCK_LEVEL_*) -----------------------------------
OPLOCK_NONE = "NONE"
OPLOCK_READ = "READ"            # SMB2_OPLOCK_LEVEL_II (shared)
OPLOCK_EXCLUSIVE = "EXCLUSIVE"  # SMB2_OPLOCK_LEVEL_EXCLUSIVE
OPLOCK_BATCH = "BATCH"          # SMB2_OPLOCK_LEVEL_BATCH
OPLOCK_LEVELS = (OPLOCK_NONE, OPLOCK_READ, OPLOCK_EXCLUSIVE, OPLOCK_BATCH)

# -- durable handle kinds --------------------------------------------------
DURABLE_V1 = "DURABLE_V1"
DURABLE_V2 = "DURABLE_V2"
PERSISTENT_V2 = "PERSISTENT_V2"
# Only persistent v2 handles carry enough cluster state to move nodes.
MIGRATABLE_DURABLE_KINDS = (DURABLE_V2, PERSISTENT_V2)
NODE_FAILOVER_DURABLE_KINDS = (PERSISTENT_V2,)

# -- event types -----------------------------------------------------------
EV_FAILOVER = "failover"
EV_FAILURE = "node_failure"
EV_RECONNECT = "reconnect"
EV_COMMIT = "commit"
EV_CACHE_WRITE = "cache_write"
EV_BREAK_ACK = "break_ack"
EV_RENAME = "rename"
EV_LOCK_REQUEST = "lock_request"
EV_LOCK_RELEASE = "lock_release"
EV_OPEN = "open"
EV_CLOSE = "close"
EV_READ = "read"
EV_FLOOD = "flood"

KNOWN_EVENTS = {
    EV_FAILOVER,
    EV_FAILURE,
    EV_RECONNECT,
    EV_COMMIT,
    EV_CACHE_WRITE,
    EV_BREAK_ACK,
    EV_RENAME,
    EV_LOCK_REQUEST,
    EV_LOCK_RELEASE,
    EV_OPEN,
    EV_CLOSE,
    EV_READ,
    EV_FLOOD,
}

# -- violation codes (safety invariants broken by the modeled policy) ------
V_DUAL_WRITER = "DUAL_WRITE_AUTHORITY"
V_COMMIT_DURING_BREAK = "COMMIT_BEFORE_BREAK_COMPLETE"
V_COMMIT_FENCED = "COMMIT_ON_FENCED_NODE"
V_COMMIT_NO_AUTHORITY = "COMMIT_WITHOUT_WRITE_AUTHORITY"
V_DURABLE_FOREIGN = "DURABLE_HANDLE_FOREIGN_CLIENT"
V_DURABLE_STATE = "DURABLE_RESTORED_STATE_MISMATCH"
V_DIR_STALE = "DIRECTORY_LEASE_STALE_VIEW"
V_DIR_ORDER = "RENAME_BEFORE_DIRECTORY_BREAK"
V_LOCK_CONFLICT = "RANGE_LOCK_CONFLICT"
V_LOCK_FENCED = "LOCK_ON_FENCED_NODE"
V_CAP_BREACH = "MEMORY_CAP_EXCEEDED"

# -- blocked / denied codes (the safe policy enforcing the rules) ----------
B_FENCED = "REJECT_FENCED_NODE"
B_BREAK_PENDING = "BLOCK_COMMIT_BREAK_PENDING"
B_DURABLE_IDENTITY = "DENY_DURABLE_IDENTITY"
B_DURABLE_NOT_MIGRATABLE = "DENY_DURABLE_NOT_PERSISTENT"
B_CAP = "DENY_MEMORY_CAP"
B_QUEUE_FULL = "DENY_RECONNECT_QUEUE_FULL"
B_LOCK_WAIT = "LOCK_CONFLICT_WAIT"
B_LOCK_TIMEOUT = "LOCK_WAIT_TIMEOUT"

# -- recovery / action codes -----------------------------------------------
A_FENCE = "NODE_FENCED"
A_MIGRATE = "STATE_MIGRATED"
A_CONN_FENCE = "OLD_CONNECTION_FENCED"
A_BREAK_SENT = "LEASE_BREAK_SENT"
A_OPLOCK_BREAK_SENT = "OPLOCK_BREAK_SENT"
A_BREAK_ACK = "BREAK_ACK_RECEIVED"
A_DIR_INVALIDATE = "DIRECTORY_CACHE_INVALIDATED"
A_CACHE_INVALIDATE = "CLIENT_CACHE_INVALIDATED"
A_FLUSH = "DIRTY_CACHE_FLUSHED"
A_RENAME = "RENAME_COMMITTED"
A_DURABLE_RESTORED = "DURABLE_HANDLE_RESTORED"
A_DURABLE_QUEUED = "DURABLE_RECONNECT_QUEUED"
A_LOCK_GRANTED = "RANGE_LOCK_GRANTED"
A_LOCK_RELEASED = "RANGE_LOCK_RELEASED"
A_REVOKE = "LEASE_FORCED_REVOKED"


class ScenarioError(ValueError):
    """Raised when a scenario document is missing required structure."""


DEFAULT_LATENCY: Dict[str, float] = {
    "read_ms": 1.10,
    "write_ms": 2.20,
    "rename_ms": 2.50,
    "lock_ms": 0.70,
    "open_ms": 1.60,
    "cache_ms": 0.05,
    "jitter_ms": 0.35,
    "bandwidth_bytes_per_ms": 4096.0,
}

DEFAULT_LIMITS: Dict[str, Dict[str, Any]] = {
    "leases": {"max_entries": 4096, "max_bytes": 4 * 1024 * 1024, "record_bytes": 256},
    "break_requests": {"max_entries": 1024, "max_bytes": 1024 * 1024, "record_bytes": 320},
    "durable_handles": {"max_entries": 1024, "max_bytes": 4 * 1024 * 1024, "record_bytes": 512},
    "reconnect_queue": {"max_entries": 512, "max_bytes": 256 * 1024, "record_bytes": 256},
    "cache_state": {"max_entries": 2048, "max_bytes": 64 * 1024 * 1024, "record_bytes": 128},
    "locks": {"max_entries": 4096, "max_bytes": 2 * 1024 * 1024, "record_bytes": 200},
    "oplacks": {"max_entries": 2048, "max_bytes": 1024 * 1024, "record_bytes": 256},
}


@dataclass
class EngineConfig:
    """All timing, threshold and budget knobs with documented defaults."""

    policy: str = "strict"  # "strict" enforces the safe protocol; "permissive" reproduces the bugs
    failover_deadline_ms: int = 10000
    min_throughput_ratio: float = 0.75
    max_p99_increase_ratio: float = 0.20
    migration_base_ms: int = 150
    migration_per_record_ms: int = 12
    fence_propagation_ms: int = 350
    break_delivery_ms: int = 40
    break_timeout_ms: int = 8000
    lock_timeout_default_ms: int = 5000
    reroute_overhead_ms: float = 0.25
    latency: Dict[str, float] = field(default_factory=lambda: dict(DEFAULT_LATENCY))
    limits: Dict[str, Dict[str, Any]] = field(
        default_factory=lambda: {key: dict(value) for key, value in DEFAULT_LIMITS.items()}
    )

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "EngineConfig":
        data = data or {}
        known = {
            "policy",
            "failover_deadline_ms",
            "min_throughput_ratio",
            "max_p99_increase_ratio",
            "migration_base_ms",
            "migration_per_record_ms",
            "fence_propagation_ms",
            "break_delivery_ms",
            "break_timeout_ms",
            "lock_timeout_default_ms",
            "reroute_overhead_ms",
        }
        kwargs: Dict[str, Any] = {}
        for key in known:
            if key in data:
                kwargs[key] = data[key]
        latency = dict(DEFAULT_LATENCY)
        if isinstance(data.get("latency"), dict):
            for key, value in data["latency"].items():
                latency[key] = float(value)
        kwargs["latency"] = latency
        limits = {key: dict(value) for key, value in DEFAULT_LIMITS.items()}
        if isinstance(data.get("limits"), dict):
            for name, spec in data["limits"].items():
                if name not in limits:
                    limits[name] = {"record_bytes": 128}
                if isinstance(spec, dict):
                    limits[name].update(spec)
        kwargs["limits"] = limits
        policy = str(kwargs.get("policy", "strict")).lower()
        if policy not in ("strict", "permissive"):
            raise ScenarioError("config.policy must be 'strict' or 'permissive'")
        kwargs["policy"] = policy
        return cls(**kwargs)

    def limit(self, name: str) -> Dict[str, Any]:
        return self.limits[name]


@dataclass
class WorkloadSpec:
    duration_ms: int = 60000
    start_ms: int = 0
    seed: int = 20261210
    streams: List[Dict[str, Any]] = field(default_factory=list)
    unaffected_targets: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> Optional["WorkloadSpec"]:
        if not data:
            return None
        streams = data.get("streams") or []
        if not isinstance(streams, list) or not streams:
            raise ScenarioError("workload.streams must be a non-empty list")
        normalized = []
        for index, stream in enumerate(streams):
            if not isinstance(stream, dict):
                raise ScenarioError(f"workload.streams[{index}] must be an object")
            if not stream.get("client") or not stream.get("target"):
                raise ScenarioError(f"workload.streams[{index}] requires client and target")
            rate = float(stream.get("rate_ops_s", 100))
            if rate <= 0:
                raise ScenarioError(f"workload.streams[{index}].rate_ops_s must be positive")
            normalized.append(
                {
                    "client": str(stream["client"]),
                    "target": str(stream["target"]),
                    "rate_ops_s": rate,
                    "write_fraction": float(stream.get("write_fraction", 0.2)),
                    "avg_bytes": int(stream.get("avg_bytes", 512)),
                    "cache_backed": bool(stream.get("cache_backed", False)),
                }
            )
        return cls(
            duration_ms=int(data.get("duration_ms", 60000)),
            start_ms=int(data.get("start_ms", 0)),
            seed=int(data.get("seed", 20261210)),
            streams=normalized,
            unaffected_targets=[str(item) for item in data.get("unaffected_targets", [])],
        )


@dataclass
class Scenario:
    name: str
    seed: int
    horizon_ms: int
    config: EngineConfig
    nodes: List[Dict[str, Any]]
    clients: List[Dict[str, Any]]
    files: List[Dict[str, Any]]
    leases: List[Dict[str, Any]]
    oplacks: List[Dict[str, Any]]
    durables: List[Dict[str, Any]]
    locks: List[Dict[str, Any]]
    caches: List[Dict[str, Any]]
    workload: Optional[WorkloadSpec]
    events: List[Dict[str, Any]]
    source_path: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any], source_path: Optional[str] = None) -> "Scenario":
        if not isinstance(data, dict):
            raise ScenarioError("scenario document must be a JSON object")
        events = data.get("events") or []
        if not isinstance(events, list):
            raise ScenarioError("events must be a list")
        normalized_events: List[Dict[str, Any]] = []
        for index, event in enumerate(events):
            if not isinstance(event, dict):
                raise ScenarioError(f"events[{index}] must be an object")
            if "t" not in event or not isinstance(event["t"], int):
                raise ScenarioError(f"events[{index}] requires integer 't' (milliseconds)")
            event_type = event.get("type")
            if event_type not in KNOWN_EVENTS:
                raise ScenarioError(
                    f"events[{index}] has unknown type {event_type!r}; "
                    f"known: {sorted(KNOWN_EVENTS)}"
                )
            normalized_events.append(dict(event))
        initial = data.get("initial") or {}
        if not isinstance(initial, dict):
            raise ScenarioError("initial must be an object")
        config = EngineConfig.from_dict(data.get("config"))
        workload = WorkloadSpec.from_dict(data.get("workload"))
        return cls(
            name=str(data.get("name", source_path or "unnamed-scenario")),
            seed=int(data.get("seed", 20261210)),
            horizon_ms=int(data.get("horizon_ms", 12000)),
            config=config,
            nodes=list(initial.get("nodes") or []),
            clients=list(initial.get("clients") or []),
            files=list(initial.get("files") or []),
            leases=list(initial.get("leases") or []),
            oplacks=list(initial.get("oplacks") or []),
            durables=list(initial.get("durable_handles") or []),
            locks=list(initial.get("locks") or []),
            caches=list(initial.get("caches") or []),
            workload=workload,
            events=normalized_events,
            source_path=str(source_path) if source_path else None,
        )


def load_scenario(path: str | Path) -> Scenario:
    """Load and validate a JSON scenario file."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise ScenarioError(f"cannot read scenario {source}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScenarioError(f"invalid JSON in {source}: {exc}") from exc
    return Scenario.from_dict(data, source_path=source)
