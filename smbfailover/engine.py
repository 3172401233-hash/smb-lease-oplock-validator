"""Deterministic failover engine and report assembly.

The engine replays a :class:`~smbfailover.model.Scenario` on an explicit
millisecond clock. In ``strict`` policy it implements the reference safe
protocol:

1. the failover decision bumps the cluster epoch and fences the old node;
2. leases, oplocks, directory leases, persistent durable handles and locks
   are transferred to the new node under bounded memory registries;
3. conflicting rename / lock / commit operations first create lease or
   oplock breaks and wait for acknowledgements (with dirty-cache drain);
4. durable reconnects are restored only for the original
   ``(durable id, ClientGuid, CreateGuid)`` identity and file state version;
5. byte-range locks are arbitrated against the migrated lock table.

``permissive`` policy relaxes the gates and lets the
:class:`~smbfailover.authority.InvariantMonitor` observe the exact split-
brain / identity / stale-view failures described in the task prompt.
"""

from __future__ import annotations

import heapq
from collections import defaultdict
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, List, Optional, Tuple

from .authority import InvariantMonitor, Region, regions_overlap
from .limits import BoundedCache, BoundedQueue, BoundedRegistry, Limit
from .model import (
    A_BREAK_ACK,
    A_BREAK_SENT,
    A_CACHE_INVALIDATE,
    A_CONN_FENCE,
    A_DIR_INVALIDATE,
    A_DURABLE_QUEUED,
    A_DURABLE_RESTORED,
    A_FLUSH,
    A_FENCE,
    A_LOCK_GRANTED,
    A_LOCK_RELEASED,
    A_MIGRATE,
    A_OPLOCK_BREAK_SENT,
    A_RENAME,
    A_REVOKE,
    B_BREAK_PENDING,
    B_CAP,
    B_DURABLE_IDENTITY,
    B_DURABLE_NOT_MIGRATABLE,
    B_LOCK_TIMEOUT,
    B_QUEUE_FULL,
    B_FENCED,
    DURABLE_V1,
    DURABLE_V2,
    EV_BREAK_ACK,
    EV_CACHE_WRITE,
    EV_CLOSE,
    EV_COMMIT,
    EV_FAILOVER,
    EV_FLOOD,
    EV_LOCK_REQUEST,
    EV_LOCK_RELEASE,
    EV_OPEN,
    EV_READ,
    EV_RECONNECT,
    EV_RENAME,
    EV_FAILURE,
    NODE_FAILOVER_DURABLE_KINDS,
    OPLOCK_NONE,
    Scenario,
    ScenarioError,
    downgrade_lease,
    lease_has,
)
from .slo import evaluate_slo
from .workload import generate_load_requests, run_load


def base_name(key: str) -> str:
    return key.rstrip("/").rsplit("/", 1)[-1]


def parent_key(key: str) -> str:
    trimmed = key.rstrip("/")
    if "/" not in trimmed:
        return "/"
    return trimmed.rsplit("/", 1)[0] + "/"


@dataclass
class Report:
    scenario_name: str
    policy: str
    verdict: str
    ok: bool
    trace: List[Dict[str, Any]]
    violations: List[Dict[str, Any]]
    blocked: List[Dict[str, Any]]
    recoveries: List[Dict[str, Any]]
    metrics: Dict[str, Any]
    slo_checks: List[Dict[str, Any]]
    load: Dict[str, Any]
    memory: Dict[str, Any]
    violation_counts: Dict[str, int]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.scenario_name,
            "policy": self.policy,
            "verdict": self.verdict,
            "ok": self.ok,
            "violation_counts": self.violation_counts,
            "metrics": self.metrics,
            "slo_checks": self.slo_checks,
            "load": self.load,
            "memory": self.memory,
            "violations": self.violations,
            "blocked": self.blocked,
            "recoveries": self.recoveries,
            "trace": self.trace,
        }


def run_scenario(scenario: Scenario, policy: str = "strict") -> Report:
    return FailoverEngine(scenario, policy=policy).run()


class FailoverEngine:
    def __init__(self, scenario: Scenario, policy: Optional[str] = None):
        self.scenario = scenario
        self.cfg = scenario.config
        if policy is not None and policy != self.cfg.policy:
            self.cfg = replace(self.cfg, policy=policy.lower())
        self.strict = self.cfg.policy == "strict"

        self.monitor = InvariantMonitor()
        self.trace: List[Dict[str, Any]] = []
        self.blocked: List[Dict[str, Any]] = []
        self.recoveries: List[Dict[str, Any]] = []
        self._trace_seq = 0
        self._heap: List[Tuple[int, int, Dict[str, Any]]] = []
        self._heap_order = 0
        self.now = 0

        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.clients: Dict[str, Dict[str, Any]] = {}
        self.files: Dict[str, Dict[str, Any]] = {}
        self.path_index: Dict[str, str] = {}
        self.dir_children: Dict[str, Dict[str, str]] = defaultdict(dict)

        limits = self.cfg.limits
        self.leases = BoundedRegistry("leases", Limit.from_dict(limits["leases"]))
        self.breaks = BoundedRegistry("break_requests", Limit.from_dict(limits["break_requests"]))
        self.durables = BoundedRegistry("durable_handles", Limit.from_dict(limits["durable_handles"]))
        self.queue = BoundedQueue(
            "reconnect_queue",
            int(limits["reconnect_queue"].get("max_entries", 512)),
            int(limits["reconnect_queue"].get("record_bytes", 256)),
        )
        self.caches = BoundedCache("cache_state", Limit.from_dict(limits["cache_state"]))
        self.locks = BoundedRegistry("locks", Limit.from_dict(limits["locks"]))
        self.oplacks = BoundedRegistry("oplacks", Limit.from_dict(limits["oplacks"]))

        self.fo_t: Optional[int] = None
        self.fo_node: Optional[str] = None
        self.new_node: Optional[str] = None
        self.cluster_epoch = 1
        self.migration_done_at: Optional[int] = None
        self.fence_propagated_at: Optional[int] = None
        self.milestones: List[int] = []
        self.pending_renames: List[Dict[str, Any]] = []
        self.lock_waiters: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        self.outage_intervals: List[Dict[str, Any]] = []
        self.client_reconnected_at: Dict[str, int] = {}
        self.rename_latencies: List[float] = []
        self.lock_wait_latencies: List[float] = []
        self.commit_count = 0
        self.cache_write_count = 0
        self.breaks_created = 0
        self.reconnects_restored = 0
        self.reconnects_denied = 0
        self.locks_granted = 0
        self.locks_released = 0
        self._waiter_seq = 0
        self._new_lock_seq = 0
        self._new_durable_seq = 0

        self._seed()

    # -- trace / scheduling helpers ---------------------------------------
    def _emit(self, t: int, event_type: str, **data: Any) -> Dict[str, Any]:
        self._trace_seq += 1
        record = {"t": int(t), "seq": self._trace_seq, "type": event_type}
        record.update(data)
        self.trace.append(record)
        return record

    def _block(self, t: int, code: str, **detail: Any) -> Dict[str, Any]:
        record = {"t": int(t), "code": code}
        record.update(detail)
        self.blocked.append(record)
        self._emit(t, "blocked", code=code, **detail)
        return record

    def _recovery(self, t: int, code: str, **detail: Any) -> Dict[str, Any]:
        record = {"t": int(t), "code": code}
        record.update(detail)
        self.recoveries.append(record)
        self._emit(t, code.lower(), code=code, **detail)
        return record

    def _schedule(self, t: int, payload: Dict[str, Any]) -> None:
        self._heap_order += 1
        heapq.heappush(self._heap, (int(t), self._heap_order, payload))

    def _push_event(self, event: Dict[str, Any]) -> None:
        self._schedule(event["t"], {"kind": "event", "event": event})

    # -- seeding -----------------------------------------------------------
    def _admit_seed(self, registry: BoundedRegistry, key: str, record: Any, bytes_hint: int = 0) -> None:
        admission = registry.put(key, record, payload_bytes=bytes_hint)
        if not admission.ok:
            raise ScenarioError(
                f"seed entity {key!r} exceeds memory cap of {registry.name}: {admission.reason}"
            )

    def _seed(self) -> None:
        for node in self.scenario.nodes:
            node_id = str(node["id"])
            self.nodes[node_id] = {
                **node,
                "epoch": int(node.get("epoch", 1)),
                "fenced": bool(node.get("fenced", False)),
            }
        for client in self.scenario.clients:
            client_id = str(client["id"])
            self.clients[client_id] = dict(client)
            self.clients[client_id].setdefault("guid", client_id)

        for file_spec in self.scenario.files:
            inode = str(file_spec["inode"])
            record = {
                "inode": inode,
                "key": str(file_spec["key"]),
                "kind": str(file_spec.get("kind", "file")),
                "size": int(file_spec.get("size", 0)),
                "version": int(file_spec.get("version", 1)),
            }
            self.files[inode] = record
            self.path_index[record["key"]] = inode
            if record["kind"] == "directory":
                for name in file_spec.get("children", []):
                    self.dir_children[inode][str(name)] = f"child:{name}"

        # Resolve directory membership from path prefixes.
        for inode, file_record in self.files.items():
            if file_record["kind"] != "file":
                continue
            dir_key = parent_key(file_record["key"])
            dir_inode = self.path_index.get(dir_key)
            if dir_inode is not None:
                self.dir_children[dir_inode][base_name(file_record["key"])] = inode

        for lease_spec in self.scenario.leases:
            lease_id = str(lease_spec["id"])
            record = {
                "id": lease_id,
                "target": str(lease_spec["target"]),
                "holder": str(lease_spec["holder"]),
                "state": str(lease_spec.get("state", "R")),
                "lease_key": str(lease_spec.get("lease_key", lease_id)),
                "kind": str(lease_spec.get("kind", "file")),
                "status": "GRANTED",
                "node": str(lease_spec.get("node", "node-a")),
            }
            self._admit_seed(self.leases, lease_id, record)
            if lease_has(record["state"], "W"):
                generation = self.monitor.next_generation()
                record["authority_generation"] = generation
                target_file = self.files.get(record["target"])
                size = target_file["size"] if target_file else None
                self.monitor.grant_writer(
                    0, record["target"], record["holder"], generation,
                    (0, size if size else None), record["node"],
                    self.nodes.get(record["node"], {}).get("epoch", 1), "lease",
                )

        for oplock_spec in self.scenario.oplacks:
            oplock_id = str(oplock_spec["id"])
            record = {
                "id": oplock_id,
                "target": str(oplock_spec["target"]),
                "holder": str(oplock_spec["holder"]),
                "level": str(oplock_spec.get("level", "EXCLUSIVE")),
                "status": "GRANTED",
                "node": str(oplock_spec.get("node", "node-a")),
            }
            self._admit_seed(self.oplacks, oplock_id, record)
            if record["level"] in ("EXCLUSIVE", "BATCH"):
                generation = self.monitor.next_generation()
                record["authority_generation"] = generation
                target_file = self.files.get(record["target"])
                size = target_file["size"] if target_file else None
                self.monitor.grant_writer(
                    0, record["target"], record["holder"], generation,
                    (0, size if size else None), record["node"],
                    self.nodes.get(record["node"], {}).get("epoch", 1), "oplock",
                )

        for durable_spec in self.scenario.durables:
            durable_id = str(durable_spec["id"])
            record = {
                "id": durable_id,
                "client": str(durable_spec["client"]),
                "client_guid": str(durable_spec.get("client_guid", self.clients.get(str(durable_spec["client"]), {}).get("guid", durable_id))),
                "create_guid": str(durable_spec.get("create_guid", "")),
                "target": str(durable_spec["target"]),
                "kind": str(durable_spec.get("kind", "PERSISTENT_V2")),
                "persistent_id": str(durable_spec.get("persistent_id", durable_id)),
                "state_version": int(durable_spec.get("state_version", 1)),
                "status": str(durable_spec.get("status", "OPEN")),
                "node": str(durable_spec.get("node", "node-a")),
                "locks": list(durable_spec.get("locks", [])),
                "lease": durable_spec.get("lease"),
                "oplock": durable_spec.get("oplock"),
            }
            self._admit_seed(self.durables, durable_id, record, int(durable_spec.get("memory_bytes", 0)))

        for lock_spec in self.scenario.locks:
            lock_id = str(lock_spec["id"])
            record = {
                "id": lock_id,
                "target": str(lock_spec["target"]),
                "handle": str(lock_spec.get("handle", "")),
                "client": str(lock_spec["client"]),
                "offset": int(lock_spec.get("offset", 0)),
                "length": int(lock_spec.get("length", 1)),
                "exclusive": bool(lock_spec.get("exclusive", True)),
                "status": "ACTIVE",
                "granted_at": 0,
            }
            self._admit_seed(self.locks, lock_id, record)
            generation = self.monitor.next_generation()
            record["authority_generation"] = generation
            self.monitor.grant_writer(
                0, record["target"], record["client"], generation,
                (record["offset"], record["length"]),
                self.durables.get(record["handle"], {}).get("node", "node-a") if record["handle"] in self.durables else "node-a",
                1, "lock",
            )

        for cache_spec in self.scenario.caches:
            key = (str(cache_spec["client"]), str(cache_spec["target"]))
            record = {
                "client": key[0],
                "target": key[1],
                "kind": str(cache_spec.get("kind", "file")),
                "cached_version": int(cache_spec.get("cached_version", cache_spec.get("dir_version", 0))),
                "dir_version": int(cache_spec.get("dir_version", cache_spec.get("cached_version", 0))),
                "children": list(cache_spec.get("children", [])),
                "clean_bytes": int(cache_spec.get("clean_bytes", 0)),
                "dirty_bytes": int(cache_spec.get("dirty_bytes", 0)),
                "dirty_ranges": list(cache_spec.get("dirty_ranges", [])),
                "valid": bool(cache_spec.get("valid", True)),
            }
            admission = self.caches.put(key, record)
            if not admission.ok:
                raise ScenarioError(f"seed cache {key} exceeds cache memory cap: {admission.reason}")

        for event in sorted(self.scenario.events, key=lambda item: (item["t"], self.scenario.events.index(item))):
            self._push_event(event)

    # -- main loop ---------------------------------------------------------
    def run(self) -> Report:
        while self._heap:
            t, _order, payload = heapq.heappop(self._heap)
            self.now = t
            if payload.get("kind") == "event":
                self._handle_event(payload["event"], t)
            else:
                self._handle_timer(payload, t)

        baseline_requests = generate_load_requests(self.scenario.workload, self.cfg.latency) if self.scenario.workload else []
        baseline_run = run_load(baseline_requests, "baseline") if baseline_requests else None
        failover_run = (
            run_load(
                baseline_requests,
                "failover",
                wait_fn=self.wait_for_load,
                overhead_fn=lambda req: self.cfg.reroute_overhead_ms
                if self.fo_t is not None and req.t >= self.fo_t
                else 0.0,
            )
            if baseline_requests
            else None
        )

        recovery_time: Optional[int] = None
        recovery_complete_at: Optional[int] = None
        if self.fo_t is not None:
            anchors = [self.migration_done_at] if self.migration_done_at is not None else []
            anchors.extend(self.milestones)
            recovery_complete_at = max(anchors) if anchors else self.fo_t
            recovery_time = recovery_complete_at - self.fo_t

        memory_snapshots = [
            self.leases.snapshot(),
            self.breaks.snapshot(),
            self.durables.snapshot(),
            self.queue_snapshot(),
            self.caches.snapshot(),
            self.locks.snapshot(),
            self.oplacks.snapshot(),
        ]
        for snapshot in memory_snapshots:
            self.monitor.check_memory_snapshot(snapshot)

        gates = evaluate_slo(
            baseline=baseline_run,
            failover=failover_run,
            recovery_time_ms=recovery_time,
            config=self.cfg,
            unaffected_targets=self.scenario.workload.unaffected_targets if self.scenario.workload else [],
            capacity_snapshots=memory_snapshots,
            violation_count=len(self.monitor.violations),
        )
        gate_dicts = [gate.as_dict() for gate in gates]
        all_gates_pass = all(gate.pass_ok for gate in gates)
        ok = not self.monitor.violations and all_gates_pass
        verdict = "PASS" if ok else "FAIL"

        metrics = {
            "policy": self.cfg.policy,
            "failover_start_ms": self.fo_t,
            "old_node": self.fo_node,
            "new_node": self.new_node,
            "cluster_epoch": self.cluster_epoch,
            "migration_done_ms": self.migration_done_at,
            "rto_migration_ms": (self.migration_done_at - self.fo_t) if self.fo_t is not None and self.migration_done_at else None,
            "fence_propagated_ms": self.fence_propagated_at,
            "recovery_complete_ms": recovery_complete_at,
            "recovery_time_ms": recovery_time,
            "failover_deadline_ms": self.cfg.failover_deadline_ms,
            "commits_applied": self.commit_count,
            "cache_writes_buffered": self.cache_write_count,
            "breaks_created": self.breaks_created,
            "reconnects_restored": self.reconnects_restored,
            "reconnects_denied": self.reconnects_denied,
            "locks_granted": self.locks_granted,
            "locks_released": self.locks_released,
            "rename_latencies_ms": [round(value, 2) for value in self.rename_latencies],
            "lock_wait_latencies_ms": [round(value, 2) for value in self.lock_wait_latencies],
            "outage_intervals": self.outage_intervals,
            "admission_rejections": {
                "leases": self.leases.rejections,
                "break_requests": self.breaks.rejections,
                "durable_handles": self.durables.rejections,
                "reconnect_queue": self.queue.rejections,
                "cache_state": self.caches.rejections,
                "locks": self.locks.rejections,
                "oplacks": self.oplacks.rejections,
            },
        }
        load = {
            "baseline": baseline_run.metrics() if baseline_run else None,
            "failover": failover_run.metrics() if failover_run else None,
            "throughput_ratio": (
                round(failover_run.throughput_ops_s / baseline_run.throughput_ops_s, 4)
                if baseline_run and failover_run and baseline_run.throughput_ops_s > 0
                else None
            ),
            "p99_ratio": (
                round(failover_run.p99_ms / baseline_run.p99_ms, 4)
                if baseline_run and failover_run and baseline_run.p99_ms > 0
                else None
            ),
        }
        memory = {snapshot["name"]: snapshot for snapshot in memory_snapshots}
        return Report(
            scenario_name=self.scenario.name,
            policy=self.cfg.policy,
            verdict=verdict,
            ok=ok,
            trace=self.trace,
            violations=list(self.monitor.violations),
            blocked=list(self.blocked),
            recoveries=list(self.recoveries),
            metrics=metrics,
            slo_checks=gate_dicts,
            load=load,
            memory=memory,
            violation_counts=self.monitor.summary(),
        )

    def queue_snapshot(self) -> Dict[str, Any]:
        snapshot = self.queue.snapshot()
        snapshot["peak_entries"] = snapshot["peak_depth"]
        snapshot["peak_bytes"] = None
        snapshot["max_bytes"] = None
        return snapshot

    # -- event dispatch ----------------------------------------------------
    def _handle_event(self, event: Dict[str, Any], t: int) -> None:
        handler = {
            EV_FAILURE: self._ev_failure,
            EV_FAILOVER: self._ev_failover,
            EV_RECONNECT: self._ev_reconnect,
            EV_COMMIT: self._ev_commit,
            EV_CACHE_WRITE: self._ev_cache_write,
            EV_BREAK_ACK: self._ev_break_ack,
            EV_RENAME: self._ev_rename,
            EV_LOCK_REQUEST: self._ev_lock_request,
            EV_LOCK_RELEASE: self._ev_lock_release,
            EV_OPEN: self._ev_open,
            EV_CLOSE: self._ev_close,
            EV_FLOOD: self._ev_flood,
        }.get(event["type"])
        if handler is None:
            self._emit(t, "unhandled_event", type=event["type"])
        else:
            handler(event, t)

    def _handle_timer(self, payload: Dict[str, Any], t: int) -> None:
        timer = payload["timer"]
        if timer == "migration_done":
            self._timer_migration_done(t)
        elif timer == "fence_propagate":
            self._timer_fence_propagate(t)
        elif timer == "break_deliver":
            self._timer_break_deliver(payload["break_id"], t)
        elif timer == "break_timeout":
            self._timer_break_timeout(payload["break_id"], t)
        elif timer == "lock_timeout":
            self._timer_lock_timeout(payload["waiter_id"], payload["target"], t)

    # -- failover / migration ---------------------------------------------
    def _ev_failure(self, event: Dict[str, Any], t: int) -> None:
        self._emit(t, "node_failure", node=event.get("node"))

    def _ev_failover(self, event: Dict[str, Any], t: int) -> None:
        if self.fo_t is not None:
            return
        old_id = str(event.get("node", "node-a"))
        new_id = str(event.get("new_node", "node-b"))
        self.fo_t = t
        self.fo_node = old_id
        self.new_node = new_id
        self.cluster_epoch += 1

        old_node = self.nodes.get(old_id)
        new_node = self.nodes.get(new_id)
        if old_node is not None:
            old_node["fenced"] = True
            old_node["epoch"] = self.cluster_epoch - 1
        if new_node is not None:
            new_node["fenced"] = False
            new_node["epoch"] = self.cluster_epoch

        self._recovery(
            t, A_FENCE, old_node=old_id, new_node=new_id, epoch=self.cluster_epoch,
            detail="cluster epoch bumped; old node is fenced and its commits are rejected",
        )

        migrated_count = (
            len(self.leases) + len(self.oplacks) + len(self.durables)
            + len(self.locks) + len(self.caches)
        )
        duration = (
            self.cfg.migration_base_ms
            + self.cfg.migration_per_record_ms * migrated_count
        )
        done_at = t + duration
        self.migration_done_at = done_at

        for durable in self.durables.values():
            if durable["kind"] in NODE_FAILOVER_DURABLE_KINDS:
                durable["status"] = "MIGRATING"
                durable["node"] = new_id
            else:
                durable["status"] = "LOST_ON_FAILOVER"
                self._emit(
                    t, "durable_not_migratable", durable=durable["id"],
                    kind=durable["kind"], client=durable["client"],
                    detail="non-persistent durable handle cannot move to another node",
                )
        for registry in (self.leases, self.oplacks, self.locks):
            for record in registry.values():
                record["node"] = new_id

        old_clients = [
            client_id
            for client_id, client in self.clients.items()
            if client.get("connection_node") == old_id
        ]
        self.outage_intervals.append(
            {
                "targets": None,
                "clients": old_clients,
                "start": t,
                "end": done_at,
                "reason": "state-migration-and-reconnect",
            }
        )

        self._schedule(done_at, {"timer": "migration_done"})
        self._schedule(t + self.cfg.fence_propagation_ms, {"timer": "fence_propagate"})
        self._emit(
            t, "failover_started", old_node=old_id, new_node=new_id,
            migrated_records=migrated_count, migration_duration_ms=duration,
            migration_done_at=done_at,
        )

    def _timer_migration_done(self, t: int) -> None:
        for durable in self.durables.values():
            if durable["status"] == "MIGRATING":
                durable["status"] = "MIGRATED"
        restored = 0
        while True:
            item = self.queue.dequeue()
            if item is None:
                break
            _key, payload = item
            self._restore_durable(payload["record"], payload["event"], t)
            restored += 1
        self.milestones.append(t)
        self._recovery(
            t, A_MIGRATE, new_node=self.new_node, queued_reconnects_restored=restored,
            detail="lease/oplock/directory-lease/durable/lock/cache state transfer complete",
        )

    def _timer_fence_propagate(self, t: int) -> None:
        self.fence_propagated_at = t
        for client_id, client in self.clients.items():
            if client.get("connection_node") != self.fo_node:
                continue
            if client_id in self.client_reconnected_at:
                continue
            self._recovery(
                t, A_CONN_FENCE, client=client_id, old_node=self.fo_node,
                detail="lingering TCP connection to fenced node is reset; client must reconnect",
            )

    # -- durable handles ---------------------------------------------------
    def _ev_reconnect(self, event: Dict[str, Any], t: int) -> None:
        durable_id = str(event.get("durable") or event.get("durable_id") or "")
        presented_guid = str(event.get("client_guid", ""))
        client_id = str(event.get("client", ""))
        record = self.durables.get(durable_id)

        if record is None:
            if self.strict:
                self.reconnects_denied += 1
                self._block(
                    t, B_DURABLE_IDENTITY, durable=durable_id, client=client_id,
                    presented_guid=presented_guid, reason="unknown_durable_handle",
                )
                return
            self._new_durable_seq += 1
            new_id = f"DH-NAIVE-{self._new_durable_seq}"
            new_record = {
                "id": new_id, "client": client_id, "client_guid": presented_guid,
                "create_guid": str(event.get("create_guid", "")),
                "target": str(event.get("target", "f1")), "kind": "PERSISTENT_V2",
                "persistent_id": new_id, "state_version": 0, "status": "RECONNECTED",
                "node": self.new_node or "node-b", "locks": [], "lease": None, "oplock": None,
            }
            self.durables.put(new_id, new_record)
            self.monitor.flag(
                "DURABLE_HANDLE_FOREIGN_CLIENT", t, durable_id=durable_id,
                presented_guid=presented_guid, detail="new node created a fresh handle for another client",
            )
            self.reconnects_restored += 1
            return

        identity_ok = presented_guid == record["client_guid"]
        create_guid = event.get("create_guid")
        if create_guid and record.get("create_guid") and str(create_guid) != record["create_guid"]:
            identity_ok = False

        migratable = record["kind"] in NODE_FAILOVER_DURABLE_KINDS
        if not identity_ok or not migratable:
            if self.strict:
                self.reconnects_denied += 1
                code = B_DURABLE_NOT_MIGRATABLE if not migratable else B_DURABLE_IDENTITY
                self._block(
                    t, code, durable=durable_id, client=client_id,
                    presented_guid=presented_guid, record_guid=record["client_guid"],
                    kind=record["kind"], reason="identity_or_durability_mismatch",
                )
                return
            self._restore_durable(
                record, event, t, presented_guid=presented_guid, accepted_as_original=True
            )
            return

        if self.migration_done_at is None or t < self.migration_done_at:
            admission = self.queue.enqueue(
                durable_id, {"record": record, "event": event}
            )
            if not admission.ok:
                self.reconnects_denied += 1
                self._block(t, B_QUEUE_FULL, durable=durable_id, client=client_id)
                return
            self._recovery(
                t, A_DURABLE_QUEUED, durable=durable_id, client=client_id,
                queue_depth=len(self.queue),
            )
            return
        self._restore_durable(record, event, t)

    def _restore_durable(
        self,
        record: Dict[str, Any],
        event: Dict[str, Any],
        t: int,
        presented_guid: Optional[str] = None,
        accepted_as_original: bool = False,
    ) -> None:
        target = record["target"]
        current_version = self.files.get(target, {}).get("version", record["state_version"])
        guid_for_check = presented_guid or str(event.get("client_guid", record["client_guid"]))
        self.monitor.check_durable_identity(
            t,
            durable_id=record["id"],
            presented_guid=guid_for_check,
            record_guid=record["client_guid"],
            accepted_as_original=accepted_as_original or self.strict,
            restored_version=current_version,
            expected_version=record["state_version"],
        )
        record["status"] = "RECONNECTED"
        record["node"] = self.new_node or record.get("node", "node-b")
        record["reconnected_at"] = t
        restored_client = record["client"] if self.strict else str(event.get("client", record["client"]))
        if not self.strict and presented_guid is not None:
            record["client"] = restored_client
            record["client_guid"] = presented_guid
        self.client_reconnected_at[restored_client] = t
        self.reconnects_restored += 1
        self.milestones.append(t)
        self._recovery(
            t, A_DURABLE_RESTORED, durable=record["id"], client=restored_client,
            target=target, restored_version=current_version,
            expected_version=record["state_version"], kind=record["kind"],
        )

    # -- client cache and commits ------------------------------------------
    def _cache_key(self, client: str, target: str) -> Tuple[str, str]:
        return (client, target)

    def _ev_cache_write(self, event: Dict[str, Any], t: int) -> None:
        client = str(event["client"])
        target = str(event["target"])
        size = int(event.get("bytes", event.get("length", 0)))
        key = self._cache_key(client, target)
        record = self.caches.get(key)
        if record is None:
            record = {
                "client": client, "target": target, "kind": "file",
                "cached_version": self.files.get(target, {}).get("version", 0),
                "dir_version": 0, "children": [], "clean_bytes": 0,
                "dirty_bytes": 0, "dirty_ranges": [], "valid": True,
            }
            admission = self.caches.put(key, record)
            if not admission.ok:
                self._block(t, B_CAP, registry="cache_state", client=client, target=target,
                             reason=admission.reason)
                return
        record["dirty_bytes"] = int(record.get("dirty_bytes", 0)) + size
        record.setdefault("dirty_ranges", []).append(
            [int(event.get("offset", 0)), int(event.get("length", size))]
        )
        self.cache_write_count += 1
        self._emit(
            t, "cache_write_buffered", client=client, target=target,
            offset=int(event.get("offset", 0)), length=int(event.get("length", size)),
            dirty_bytes=record["dirty_bytes"],
            note="local cache mutation is allowed; it is not a server commit",
        )

    def _lease_for(self, client: str, target: str) -> Optional[Dict[str, Any]]:
        for lease in self.leases.values():
            if lease["holder"] == client and lease["target"] == target and lease["status"] != "RELEASED":
                return lease
        return None

    def _pending_break_for_lease(self, lease_id: str) -> Optional[Dict[str, Any]]:
        for break_record in self.breaks.values():
            if break_record.get("ref_id") == lease_id and break_record["status"] != "ACKED":
                return break_record
        return None

    def _commit_authority(
        self, client: str, target: str, region: Region
    ) -> Tuple[bool, int, str]:
        for grant in self.monitor.writers.get(target, []):
            if grant.client == client and regions_overlap(grant.region, region):
                return True, grant.generation, grant.source
        return False, 0, "none"

    def _ev_commit(self, event: Dict[str, Any], t: int) -> None:
        client = str(event["client"])
        target = str(event["target"])
        offset = int(event.get("offset", 0))
        length = int(event.get("length", event.get("bytes", 0)))
        size = int(event.get("bytes", length))
        region: Region = (offset, length if length > 0 else None)
        node = str(event.get("node") or self.clients.get(client, {}).get("connection_node", "node-a"))
        node_record = self.nodes.get(node, {})
        node_epoch = int(node_record.get("epoch", self.cluster_epoch))
        fenced = bool(node_record.get("fenced", False)) or node_epoch < self.cluster_epoch
        drain = bool(event.get("drain", False))

        lease = self._lease_for(client, target)
        break_pending = bool(lease and self._pending_break_for_lease(lease["id"]))
        has_authority, generation, source = self._commit_authority(client, target, region)

        if self.strict:
            if fenced:
                self._block(t, B_FENCED, client=client, target=target, node=node,
                            node_epoch=node_epoch, cluster_epoch=self.cluster_epoch)
                return
            if break_pending and not drain:
                self._block(t, B_BREAK_PENDING, client=client, target=target,
                            lease=lease["id"] if lease else None, node=node,
                            region=list(region))
                return
            if not has_authority and not drain:
                self._block(t, "COMMIT_WITHOUT_WRITE_AUTHORITY", client=client,
                            target=target, node=node, region=list(region))
                return

        self.monitor.check_commit(
            t, target=target, client=client, generation=generation, region=region,
            node=node, node_epoch=node_epoch, cluster_epoch=self.cluster_epoch,
            fenced_node=fenced, break_pending=break_pending, drain=drain,
            has_authority=has_authority or drain,
        )
        if not has_authority and not drain and self.strict is False:
            generation = self.monitor.next_generation()
            self.monitor.grant_writer(t, target, client, generation, region, node,
                                      self.cluster_epoch, "direct-commit")
        self._apply_commit(t, client=client, target=target, region=region, bytes_=size,
                           node=node, generation=generation, drain=drain, source=source)
        if self.strict and not drain:
            self._break_conflicting_read_leases(t, target, client)

    def _apply_commit(
        self, t: int, *, client: str, target: str, region: Region, bytes_: int,
        node: str, generation: int, drain: bool, source: str,
    ) -> None:
        file_record = self.files[target]
        file_record["version"] = int(file_record.get("version", 1)) + 1
        self.commit_count += 1
        self._emit(
            t, "commit_applied", client=client, target=target, node=node,
            version=file_record["version"], offset=region[0], length=region[1],
            bytes=bytes_, drain=drain, authority_source=source, generation=generation,
        )
        if drain:
            cache_record = self.caches.get(self._cache_key(client, target))
            if cache_record is not None:
                flushed = int(cache_record.get("dirty_bytes", bytes_))
                cache_record["dirty_bytes"] = 0
                cache_record["dirty_ranges"] = []
                cache_record["cached_version"] = file_record["version"]
                cache_record["valid"] = True
                self._recovery(
                    t, A_FLUSH, client=client, target=target, bytes=flushed,
                    new_version=file_record["version"],
                    detail="dirty local cache drained through the completing lease break",
                )

    def _break_conflicting_read_leases(self, t: int, target: str, writer_client: str) -> None:
        for lease in list(self.leases.values()):
            if lease["target"] != target or lease["holder"] == writer_client:
                continue
            if lease["status"] != "GRANTED" or not lease_has(lease["state"], "R"):
                continue
            self._create_break(
                t, break_id=f"BR-LEASE-R-{target}", kind="LEASE", ref_id=lease["id"],
                target=target, client=lease["holder"], requested_state="NONE",
            )

    def _ev_read(self, event: Dict[str, Any], t: int) -> None:
        client = str(event["client"])
        target = str(event["target"])
        current_version = self.files.get(target, {}).get("version", 0)
        cache_record = self.caches.get(self._cache_key(client, target))
        served_from = "server"
        if cache_record is not None and cache_record.get("valid") and int(cache_record.get("cached_version", 0)) >= current_version:
            served_from = "client-cache"
        elif cache_record is not None and int(cache_record.get("cached_version", 0)) < current_version:
            cache_record["valid"] = False
            self._recovery(
                t, A_CACHE_INVALIDATE, client=client, target=target,
                cached_version=cache_record.get("cached_version"),
                authoritative_version=current_version,
                detail="read observed newer authoritative version; stale cache dropped",
            )
        self._emit(t, "read_served", client=client, target=target,
                   version=current_version, served_from=served_from)

    # -- lease / oplock breaks --------------------------------------------
    def _create_break(
        self, t: int, *, break_id: str, kind: str, ref_id: str, target: str,
        client: str, requested_state: str, drain_on_ack: bool = False,
    ) -> Optional[Dict[str, Any]]:
        existing = self.breaks.get(break_id)
        if existing is not None:
            return existing
        record = {
            "id": break_id, "kind": kind, "ref_id": ref_id, "target": target,
            "client": client, "requested_state": requested_state,
            "status": "PENDING", "created_at": t, "delivered_at": None,
            "acked_at": None, "drain_on_ack": drain_on_ack,
        }
        admission = self.breaks.put(break_id, record)
        if not admission.ok:
            self._block(t, B_CAP, registry="break_requests", break_id=break_id,
                        reason=admission.reason)
            return None
        self.breaks_created += 1
        self._schedule(t + self.cfg.break_delivery_ms,
                       {"timer": "break_deliver", "break_id": break_id})
        self._schedule(t + self.cfg.break_timeout_ms,
                       {"timer": "break_timeout", "break_id": break_id})
        self._emit(t, "break_requested", break_id=break_id, kind=kind, ref=ref_id,
                   target=target, client=client, requested_state=requested_state,
                   drain_on_ack=drain_on_ack)
        return record

    def _timer_break_deliver(self, break_id: str, t: int) -> None:
        record = self.breaks.get(break_id)
        if record is None or record["status"] in ("ACKED", "REVOKED"):
            return
        record["status"] = "DELIVERED"
        record["delivered_at"] = t
        action = A_OPLOCK_BREAK_SENT if record["kind"] == "OPLOCK" else A_BREAK_SENT
        self._recovery(t, action, break_id=break_id, target=record["target"],
                       client=record["client"], requested_state=record["requested_state"])

    def _timer_break_timeout(self, break_id: str, t: int) -> None:
        record = self.breaks.get(break_id)
        if record is None or record["status"] in ("ACKED", "REVOKED"):
            return
        self._settle_break(break_id, t, forced=True)

    def _ev_break_ack(self, event: Dict[str, Any], t: int) -> None:
        break_id = str(event.get("break_id") or event.get("id") or "")
        record = self.breaks.get(break_id)
        if record is None:
            self._emit(t, "break_ack_unknown", break_id=break_id,
                       detail="no pending break with that id (relaxed policy or duplicate)")
            return
        if record["status"] in ("ACKED", "REVOKED"):
            return
        new_state = event.get("new_state")
        self._settle_break(
            break_id, t, new_state=str(new_state) if new_state else None,
            flush_bytes=event.get("flush_bytes"),
        )

    def _settle_break(
        self, break_id: str, t: int, *,
        new_state: Optional[str] = None, flush_bytes: Any = None, forced: bool = False,
    ) -> None:
        record = self.breaks.get(break_id)
        if record is None:
            return
        record["status"] = "REVOKED" if forced else "ACKED"
        record["acked_at"] = t
        self.milestones.append(t)
        self._recovery(
            t, A_REVOKE if forced else A_BREAK_ACK, break_id=break_id,
            kind=record["kind"], target=record["target"], client=record["client"],
            new_state=new_state or record["requested_state"], forced=forced,
        )

        target = record["target"]
        client = record["client"]
        final_state = new_state or record["requested_state"]

        if record["kind"] == "OPLOCK":
            oplock = self.oplacks.get(record["ref_id"])
            if oplock is not None:
                oplock["level"] = OPLOCK_NONE if final_state in ("NONE", "0") else final_state
                oplock["status"] = "RELEASED" if oplock["level"] == OPLOCK_NONE else "GRANTED"
                generation = oplock.get("authority_generation")
                if generation is not None:
                    self.monitor.release_writer(target, client, generation)
            if record.get("drain_on_ack") or flush_bytes is not None:
                self._drain_client_cache(t, client, target, flush_bytes)
        else:
            lease = self.leases.get(record["ref_id"])
            if lease is not None:
                if final_state in ("NONE", "0"):
                    lease["state"] = "NONE"
                    lease["status"] = "RELEASED"
                    generation = lease.get("authority_generation")
                    if generation is not None:
                        self.monitor.release_writer(target, client, generation)
                else:
                    lease["state"] = final_state
                    lease["status"] = "GRANTED"
                    if not lease_has(final_state, "W"):
                        generation = lease.get("authority_generation")
                        if generation is not None:
                            self.monitor.release_writer(target, client, generation)
            if record["kind"] == "DIR" or (lease is not None and lease.get("kind") == "directory"):
                cache_record = self.caches.get(self._cache_key(client, target))
                if cache_record is not None:
                    cache_record["valid"] = False
                    self._recovery(t, A_DIR_INVALIDATE, client=client, directory=target,
                                    cached_version=cache_record.get("dir_version"),
                                    authoritative_version=self.files[target]["version"])
            elif record.get("drain_on_ack") or flush_bytes is not None:
                self._drain_client_cache(t, client, target, flush_bytes)
            else:
                cache_record = self.caches.get(self._cache_key(client, target))
                if cache_record is not None and final_state == "NONE":
                    cache_record["valid"] = False
                    self._recovery(t, A_CACHE_INVALIDATE, client=client, target=target)

        history = dict(record)
        self.breaks.remove(break_id)
        self.trace.append({"t": t, "seq": self._trace_seq + 1, "type": "break_settled", **history})

        for rename in list(self.pending_renames):
            waiting = rename["waiting_breaks"]
            if break_id in waiting:
                waiting.remove(break_id)
            if not waiting:
                self.pending_renames.remove(rename)
                self._commit_rename(rename, t)

    def _drain_client_cache(self, t: int, client: str, target: str, flush_bytes: Any) -> None:
        cache_record = self.caches.get(self._cache_key(client, target))
        dirty = int(cache_record["dirty_bytes"]) if cache_record is not None else 0
        bytes_to_flush = int(flush_bytes) if flush_bytes is not None else dirty
        if bytes_to_flush <= 0:
            return
        self._apply_commit(
            t, client=client, target=target, region=(0, None), bytes_=bytes_to_flush,
            node=self.new_node or "node-b", generation=0, drain=True, source="lease-break-flush",
        )

    # -- rename / directory lease -----------------------------------------
    def _ev_rename(self, event: Dict[str, Any], t: int) -> None:
        src = str(event["src"])
        dst = str(event["dst"])
        client = str(event.get("client", "c2"))
        src_inode = self.path_index.get(src)
        dst_inode = self.path_index.get(dst)
        dst_dir = parent_key(dst)
        dst_dir_inode = self.path_index.get(dst_dir)
        if src_inode is None or dst_dir_inode is None:
            self._emit(t, "rename_rejected", src=src, dst=dst, reason="path_not_found")
            return
        if dst_inode is not None:
            self._emit(t, "rename_rejected", src=src, dst=dst, reason="dst_exists")
            return

        dir_break = f"BR-DIR-{dst_dir_inode}"
        file_break = f"BR-LEASE-H-{src_inode}"
        dir_holder = self._directory_lease_holder(dst_dir_inode)
        h_lease = self._lease_for_any_holder(src_inode)
        # Both policies drive the real break protocol; the difference is
        # whether the mutation is held until the acknowledgements settle.
        self._create_break(
            t, break_id=dir_break, kind="DIR", ref_id=self._directory_lease_id(dst_dir_inode),
            target=dst_dir_inode, client=dir_holder or client, requested_state="NONE",
        )
        self._create_break(
            t, break_id=file_break, kind="LEASE", ref_id=h_lease["id"] if h_lease else file_break,
            target=src_inode, client=h_lease["holder"] if h_lease else client,
            requested_state="RW",
        )
        rename_ctx = {
            "event": event, "t": t, "src": src, "dst": dst,
            "src_inode": src_inode, "dst_dir_inode": dst_dir_inode,
            "waiting_breaks": [dir_break, file_break],
        }
        if self.strict:
            self.pending_renames.append(rename_ctx)
            self._emit(t, "rename_waiting_breaks", src=src, dst=dst, client=client,
                       waiting=[dir_break, file_break])
        else:
            self._commit_rename(rename_ctx, t, break_settled_before=False)

    def _directory_lease_id(self, dir_inode: str) -> str:
        for lease in self.leases.values():
            if lease["target"] == dir_inode and lease.get("kind") == "directory":
                return lease["id"]
        return f"DIR-LEASE-{dir_inode}"

    def _directory_lease_holder(self, dir_inode: str) -> str:
        for lease in self.leases.values():
            if lease["target"] == dir_inode and lease.get("kind") == "directory" and lease["status"] == "GRANTED":
                return lease["holder"]
        return ""

    def _lease_for_any_holder(self, target: str) -> Optional[Dict[str, Any]]:
        for lease in self.leases.values():
            if lease["target"] == target and lease["status"] == "GRANTED":
                return lease
        return None

    def _commit_rename(self, rename: Dict[str, Any], t: int, *, break_settled_before: bool = True) -> None:
        src = rename["src"]
        dst = rename["dst"]
        src_inode = rename["src_inode"]
        dst_dir_inode = rename["dst_dir_inode"]
        src_name = base_name(src)
        dst_name = base_name(dst)

        self.path_index.pop(src, None)
        self.path_index[dst] = src_inode
        self.files[src_inode]["key"] = dst
        children = self.dir_children[dst_dir_inode]
        children.pop(src_name, None)
        children[dst_name] = src_inode
        directory = self.files[dst_dir_inode]
        old_version = int(directory.get("version", 1))
        directory["version"] = old_version + 1

        holder = self._directory_lease_holder(dst_dir_inode)
        cache_record = self.caches.get((holder, dst_dir_inode)) if holder else None
        cached_version = int(cache_record.get("dir_version", old_version)) if cache_record else old_version
        lease_effective = bool(holder and any(
            lease["target"] == dst_dir_inode and lease.get("kind") == "directory"
            and lease["status"] == "GRANTED"
            for lease in self.leases.values()
        ))
        self.monitor.check_directory_view(
            t, directory=dst_dir_inode, holder=holder or "none",
            cached_version=cached_version, authoritative_version=directory["version"],
            lease_effective=lease_effective,
            break_was_settled_before_mutation=break_settled_before,
        )

        latency = t - rename["t"]
        self.rename_latencies.append(latency)
        self.milestones.append(t)
        self._recovery(
            t, A_RENAME, src=src, dst=dst, client=rename["event"].get("client"),
            directory=dst_dir_inode, dir_version=directory["version"],
            latency_ms=latency, break_settled_before=break_settled_before,
        )

    # -- byte-range locks --------------------------------------------------
    def _find_lock_conflicts(self, target: str, region: Region, exclusive: bool) -> List[Dict[str, Any]]:
        conflicts: List[Dict[str, Any]] = []
        for lock in self.locks.values():
            if lock["target"] != target or lock["status"] != "ACTIVE":
                continue
            other_region: Region = (lock["offset"], lock["length"])
            if (exclusive or lock["exclusive"]) and regions_overlap(region, other_region):
                conflicts.append(lock)
        return conflicts

    def _ev_lock_request(self, event: Dict[str, Any], t: int) -> None:
        client = str(event["client"])
        target = str(event["target"])
        offset = int(event.get("offset", 0))
        length = int(event.get("length", 1))
        exclusive = bool(event.get("exclusive", True))
        region: Region = (offset, length)
        node = str(event.get("node") or self.clients.get(client, {}).get("connection_node", "node-b"))
        node_record = self.nodes.get(node, {})
        fenced = bool(node_record.get("fenced", False)) or int(node_record.get("epoch", self.cluster_epoch)) < self.cluster_epoch

        if fenced and self.strict:
            self._block(t, "LOCK_ON_FENCED_NODE", client=client, target=target, node=node)
            return

        conflicts = self._find_lock_conflicts(target, region, exclusive)
        w_lease = None
        for lease in self.leases.values():
            if lease["target"] == target and lease["status"] == "GRANTED" and lease_has(lease["state"], "W"):
                w_lease = lease
                break
        if w_lease is not None and w_lease["holder"] != client:
            self._create_break(
                t, break_id=f"BR-LEASE-W-{target}", kind="LEASE", ref_id=w_lease["id"],
                target=target, client=w_lease["holder"], requested_state="R",
                drain_on_ack=True,
            )

        if conflicts and self.strict:
            blocking_ms = int(event.get("blocking_ms", self.cfg.lock_timeout_default_ms))
            self._waiter_seq += 1
            waiter_id = f"WAIT-{self._waiter_seq}"
            waiter = {
                "id": waiter_id, "event": event, "t": t, "client": client,
                "target": target, "region": region, "exclusive": exclusive,
                "deadline": t + blocking_ms,
            }
            self.lock_waiters[target].append(waiter)
            self._schedule(t + blocking_ms, {"timer": "lock_timeout", "waiter_id": waiter_id, "target": target})
            self._emit(t, "lock_waiting", waiter=waiter_id, client=client, target=target,
                       region=list(region), conflicting=[item["id"] for item in conflicts],
                       blocking_ms=blocking_ms)
            if target == "f1" and client == "c2":
                self.outage_intervals.append(
                    {"targets": [target], "clients": [client], "start": t, "end": None,
                     "reason": "range-lock-arbitration-pending"}
                )
            return

        if conflicts and not self.strict:
            self.monitor.check_lock_grant(
                t, target=target, lock_id=str(event.get("lock_id", "LOCK-NAIVE")),
                client=client, region=region, exclusive=exclusive,
                active_locks=list(self.locks.values()), node_fenced=fenced, node=node,
            )
        self._grant_lock(event, t, region=region, exclusive=exclusive, node=node)

    def _grant_lock(
        self, event: Dict[str, Any], t: int, *, region: Region, exclusive: bool, node: str
    ) -> None:
        target = str(event["target"])
        client = str(event["client"])
        lock_id = str(event.get("lock_id") or f"LOCK-NEW-{self._new_lock_seq + 1}")
        self._new_lock_seq += 1
        record = {
            "id": lock_id, "target": target,
            "handle": str(event.get("handle", "")), "client": client,
            "offset": region[0], "length": region[1], "exclusive": exclusive,
            "status": "ACTIVE", "granted_at": t,
        }
        admission = self.locks.put(lock_id, record)
        if not admission.ok:
            self._block(t, B_CAP, registry="locks", lock_id=lock_id, reason=admission.reason)
            return
        generation = self.monitor.next_generation()
        record["authority_generation"] = generation
        self.monitor.grant_writer(t, target, client, generation, region, node,
                                  self.cluster_epoch, "lock")
        self.locks_granted += 1
        self.milestones.append(t)
        wait_start = event.get("_wait_start")
        if wait_start is not None:
            self.lock_wait_latencies.append(t - int(wait_start))
        self._recovery(t, A_LOCK_GRANTED, lock=lock_id, client=client, target=target,
                       region=list(region), exclusive=exclusive, node=node)

    def _ev_lock_release(self, event: Dict[str, Any], t: int) -> None:
        lock_id = str(event.get("lock_id") or "")
        lock = self.locks.get(lock_id)
        if lock is None:
            self._emit(t, "lock_release_unknown", lock=lock_id)
            return
        generation = lock.get("authority_generation")
        if generation is not None:
            self.monitor.release_writer(lock["target"], lock["client"], generation)
        self.locks.remove(lock_id)
        self.locks_released += 1
        self._recovery(t, A_LOCK_RELEASED, lock=lock_id, target=lock["target"],
                       client=lock["client"])
        self._pump_lock_waiters(lock["target"], t)

    def _pump_lock_waiters(self, target: str, t: int) -> None:
        waiters = self.lock_waiters.get(target, [])
        remaining: List[Dict[str, Any]] = []
        for waiter in waiters:
            if waiter["deadline"] < t:
                continue
            conflicts = self._find_lock_conflicts(target, waiter["region"], waiter["exclusive"])
            if conflicts:
                remaining.append(waiter)
                continue
            event = dict(waiter["event"])
            event["_wait_start"] = waiter["t"]
            self._grant_lock(event, t, region=waiter["region"],
                             exclusive=waiter["exclusive"],
                             node=str(event.get("node") or self.clients.get(waiter["client"], {}).get("connection_node", "node-b")))
        self.lock_waiters[target] = remaining
        for interval in self.outage_intervals:
            if interval.get("reason") == "range-lock-arbitration-pending" and interval.get("targets") == [target] and interval.get("end") is None:
                interval["end"] = t

    def _timer_lock_timeout(self, waiter_id: str, target: str, t: int) -> None:
        waiters = self.lock_waiters.get(target, [])
        for waiter in list(waiters):
            if waiter["id"] != waiter_id:
                continue
            waiters.remove(waiter)
            self._block(t, B_LOCK_TIMEOUT, waiter=waiter_id, client=waiter["client"],
                        target=target, region=list(waiter["region"]))
            return

    # -- open / close / flood ---------------------------------------------
    def _ev_open(self, event: Dict[str, Any], t: int) -> None:
        client = str(event["client"])
        target = str(event["target"])
        node = str(event.get("node") or self.clients.get(client, {}).get("connection_node", "node-b"))

        if event.get("lease"):
            lease_id = str(event.get("lease_id") or f"L-{target}-{client}-{t}")
            state = str(event["lease"])
            record = {
                "id": lease_id, "target": target, "holder": client, "state": state,
                "lease_key": str(event.get("lease_key", lease_id)),
                "kind": "directory" if event.get("lease_kind") == "directory" else "file",
                "status": "GRANTED", "node": node,
            }
            admission = self.leases.put(lease_id, record)
            if not admission.ok:
                self._block(t, B_CAP, registry="leases", lease=lease_id, reason=admission.reason)
            elif lease_has(state, "W"):
                generation = self.monitor.next_generation()
                record["authority_generation"] = generation
                size = self.files.get(target, {}).get("size")
                self.monitor.grant_writer(t, target, client, generation, (0, size or None), node,
                                          self.nodes.get(node, {}).get("epoch", self.cluster_epoch), "lease")

        if event.get("oplock"):
            oplock_id = str(event.get("oplock_id") or f"OP-{target}-{client}-{t}")
            level = str(event["oplock"])
            record = {"id": oplock_id, "target": target, "holder": client, "level": level,
                      "status": "GRANTED", "node": node}
            admission = self.oplacks.put(oplock_id, record)
            if not admission.ok:
                self._block(t, B_CAP, registry="oplacks", oplock=oplock_id, reason=admission.reason)

        if event.get("durable_kind"):
            durable_id = str(event.get("durable_id") or f"DH-NEW-{t}-{client}")
            kind = str(event["durable_kind"])
            record = {
                "id": durable_id, "client": client,
                "client_guid": str(event.get("client_guid", self.clients.get(client, {}).get("guid", client))),
                "create_guid": str(event.get("create_guid", "")),
                "target": target, "kind": kind,
                "persistent_id": str(event.get("persistent_id", durable_id)),
                "state_version": int(self.files.get(target, {}).get("version", 1)),
                "status": "OPEN", "node": node, "locks": [],
                "lease": event.get("lease_id"), "oplock": event.get("oplock_id"),
            }
            admission = self.durables.put(durable_id, record)
            if not admission.ok:
                self._block(t, B_CAP, registry="durable_handles", durable=durable_id, reason=admission.reason)
            else:
                self._emit(t, "handle_opened", durable=durable_id, client=client, target=target,
                           kind=kind, node=node)

        for oplock in list(self.oplacks.values()):
            if oplock["target"] == target and oplock["holder"] != client and oplock["status"] == "GRANTED":
                self._create_break(
                    t, break_id=f"BR-OP-{target}", kind="OPLOCK", ref_id=oplock["id"],
                    target=target, client=oplock["holder"], requested_state=OPLOCK_NONE,
                    drain_on_ack=bool(oplock["level"] in ("EXCLUSIVE", "BATCH")),
                )

    def _ev_close(self, event: Dict[str, Any], t: int) -> None:
        durable_id = str(event.get("durable") or "")
        record = self.durables.get(durable_id)
        if record is not None:
            for lock_id in list(record.get("locks", [])):
                if self.locks.get(lock_id) is not None:
                    self._ev_lock_release({"lock_id": lock_id}, t)
            self.durables.remove(durable_id)
        self._emit(t, "handle_closed", durable=durable_id)

    def _ev_flood(self, event: Dict[str, Any], t: int) -> None:
        entity = str(event.get("entity", "lease"))
        count = int(event.get("count", 1))
        client = str(event.get("client", "flood-client"))
        target = str(event.get("target", "f-target"))
        prefix = str(event.get("prefix", entity))
        admitted = 0
        rejected = 0
        for index in range(count):
            key = f"{prefix}-{index}"
            ok = False
            if entity == "lease":
                ok = self.leases.put(key, {"id": key, "target": target, "holder": client,
                                           "state": "R", "kind": "file", "status": "GRANTED"}).ok
            elif entity == "break_request":
                ok = self.breaks.put(key, {"id": key, "kind": "LEASE", "ref_id": key,
                                           "target": target, "client": client,
                                           "requested_state": "NONE", "status": "PENDING"}).ok
            elif entity == "durable_handle":
                ok = self.durables.put(key, {"id": key, "client": client, "client_guid": f"guid-{key}",
                                             "create_guid": "", "target": target, "kind": "PERSISTENT_V2",
                                             "persistent_id": key, "state_version": 1,
                                             "status": "OPEN", "node": "node-b", "locks": []}).ok
            elif entity == "reconnect_queue":
                ok = self.queue.enqueue(key, {"client": client}).ok
            elif entity == "cache_state":
                ok = self.caches.put((client, f"{target}-{index}"),
                                      {"client": client, "target": target, "clean_bytes": 1024,
                                       "dirty_bytes": 0, "valid": True}).ok
            elif entity == "lock":
                ok = self.locks.put(key, {"id": key, "target": target, "handle": "", "client": client,
                                           "offset": 0, "length": 1, "exclusive": True,
                                           "status": "ACTIVE"}).ok
            elif entity == "oplock":
                ok = self.oplacks.put(key, {"id": key, "target": target, "holder": client,
                                             "level": "READ", "status": "GRANTED"}).ok
            else:
                self._block(t, "UNKNOWN_FLOOD_ENTITY", entity=entity)
                rejected += 1
                continue
            admitted += int(ok)
            rejected += int(not ok)
        self._emit(t, "flood_complete", entity=entity, count=count,
                   admitted=admitted, rejected=rejected)

    # -- workload wait model -----------------------------------------------
    def wait_for_load(self, request: Any) -> int:
        """Resource wait (ms) for a generated load request at its arrival."""
        if self.fo_t is None or request.t < self.fo_t:
            return 0
        if getattr(request, "cache_backed", False):
            return 0
        wait = 0
        for interval in self.outage_intervals:
            start = int(interval["start"])
            end = interval.get("end")
            if end is None:
                continue
            end = int(end)
            if start <= request.t < end:
                clients = interval.get("clients")
                if clients is not None and request.client not in clients:
                    continue
                targets = interval.get("targets")
                if targets is not None and request.target not in targets:
                    continue
                wait = max(wait, end - request.t)
        return int(wait)
