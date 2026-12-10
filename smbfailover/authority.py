"""Cross-cutting invariant checker for the failover timeline.

The engine's strict policy prevents unsafe transitions; the monitor is the
independent validator that observes the resulting authority state and flags
any breach. In ``permissive`` policy mode the engine deliberately relaxes
the guards and the monitor reproduces the exact failure classes from the
task narrative (dual writer, commit during break, foreign durable client,
stale directory view, overlapping range locks).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .model import (
    V_CAP_BREACH,
    V_COMMIT_DURING_BREAK,
    V_COMMIT_FENCED,
    V_COMMIT_NO_AUTHORITY,
    V_DIR_STALE,
    V_DIR_ORDER,
    V_DUAL_WRITER,
    V_DURABLE_FOREIGN,
    V_DURABLE_STATE,
    V_LOCK_CONFLICT,
    V_LOCK_FENCED,
)

Region = Tuple[int, Optional[int]]  # (offset, length); length None => whole file


def regions_overlap(a: Region, b: Region) -> bool:
    """Half-open byte-range overlap; a whole-file region covers everything."""
    a_start, a_len = a
    b_start, b_len = b
    if a_len is None or b_len is None:
        return True
    a_end = a_start + a_len
    b_end = b_start + b_len
    return a_start < b_end and b_start < a_end


@dataclass
class WriterGrant:
    target: str
    client: str
    generation: int
    region: Region
    node: str
    epoch: int
    source: str  # lease | lock | direct-commit


class InvariantMonitor:
    """Collects violations while observing authority and cache state."""

    def __init__(self) -> None:
        self.violations: List[Dict[str, Any]] = []
        self.writers: Dict[str, List[WriterGrant]] = {}
        self._generation = 0

    def next_generation(self) -> int:
        self._generation += 1
        return self._generation

    def flag(self, code: str, t: int, **detail: Any) -> Dict[str, Any]:
        record = {"code": code, "t": int(t)}
        record.update(detail)
        self.violations.append(record)
        return record

    @property
    def codes(self) -> List[str]:
        return [item["code"] for item in self.violations]

    def has_code(self, code: str) -> bool:
        return code in self.codes

    # -- write authority ---------------------------------------------------
    def grant_writer(
        self,
        t: int,
        target: str,
        client: str,
        generation: int,
        region: Region,
        node: str,
        epoch: int,
        source: str,
    ) -> Optional[Dict[str, Any]]:
        """Register a write-authority grant and reject overlapping owners."""
        grants = self.writers.setdefault(target, [])
        conflict = None
        for existing in grants:
            # A single client may hold overlapping lease + lock authority;
            # only a *different* client/generation contesting a region is a
            # dual-writer violation.
            if existing.client != client and regions_overlap(existing.region, region):
                conflict = self.flag(
                    V_DUAL_WRITER,
                    t,
                    target=target,
                    new_client=client,
                    new_generation=generation,
                    new_region=list(region),
                    new_node=node,
                    existing_client=existing.client,
                    existing_generation=existing.generation,
                    existing_region=list(existing.region),
                    existing_node=existing.node,
                )
        grants.append(
            WriterGrant(target, client, generation, region, node, epoch, source)
        )
        return conflict

    def release_writer(self, target: str, client: str, generation: int) -> None:
        grants = self.writers.get(target)
        if not grants:
            return
        self.writers[target] = [
            grant
            for grant in grants
            if not (grant.client == client and grant.generation == generation)
        ]

    def check_commit(
        self,
        t: int,
        *,
        target: str,
        client: str,
        generation: int,
        region: Region,
        node: str,
        node_epoch: int,
        cluster_epoch: int,
        fenced_node: bool,
        break_pending: bool,
        drain: bool,
        has_authority: bool,
    ) -> Optional[Dict[str, Any]]:
        """Validate a client commit against every single-writer rule."""
        if fenced_node or node_epoch < cluster_epoch:
            self.flag(
                V_COMMIT_FENCED,
                t,
                target=target,
                client=client,
                node=node,
                node_epoch=node_epoch,
                cluster_epoch=cluster_epoch,
            )
        if break_pending and not drain:
            self.flag(
                V_COMMIT_DURING_BREAK,
                t,
                target=target,
                client=client,
                node=node,
                region=list(region),
            )
        if not has_authority:
            self.flag(
                V_COMMIT_NO_AUTHORITY,
                t,
                target=target,
                client=client,
                node=node,
                region=list(region),
            )
        return self.violations[-1] if self.violations else None

    # -- durable handle identity ------------------------------------------
    def check_durable_identity(
        self,
        t: int,
        *,
        durable_id: str,
        presented_guid: str,
        record_guid: str,
        accepted_as_original: bool,
        restored_version: Optional[int] = None,
        expected_version: Optional[int] = None,
    ) -> None:
        if accepted_as_original and presented_guid != record_guid:
            self.flag(
                V_DURABLE_FOREIGN,
                t,
                durable_id=durable_id,
                presented_guid=presented_guid,
                record_guid=record_guid,
            )
        if (
            accepted_as_original
            and expected_version is not None
            and restored_version is not None
            and restored_version != expected_version
        ):
            self.flag(
                V_DURABLE_STATE,
                t,
                durable_id=durable_id,
                restored_version=restored_version,
                expected_version=expected_version,
            )

    # -- directory lease freshness ----------------------------------------
    def check_directory_view(
        self,
        t: int,
        *,
        directory: str,
        holder: str,
        cached_version: int,
        authoritative_version: int,
        lease_effective: bool,
        break_was_settled_before_mutation: bool,
    ) -> None:
        if not break_was_settled_before_mutation and lease_effective:
            self.flag(
                V_DIR_ORDER,
                t,
                directory=directory,
                holder=holder,
                cached_version=cached_version,
                authoritative_version=authoritative_version,
            )
        if lease_effective and cached_version < authoritative_version:
            self.flag(
                V_DIR_STALE,
                t,
                directory=directory,
                holder=holder,
                cached_version=cached_version,
                authoritative_version=authoritative_version,
            )

    # -- byte-range locks --------------------------------------------------
    def check_lock_grant(
        self,
        t: int,
        *,
        target: str,
        lock_id: str,
        client: str,
        region: Region,
        exclusive: bool,
        active_locks: List[Dict[str, Any]],
        node_fenced: bool = False,
        node: str = "",
    ) -> List[Dict[str, Any]]:
        if node_fenced:
            self.flag(
                V_LOCK_FENCED,
                t,
                target=target,
                lock_id=lock_id,
                client=client,
                node=node,
            )
        conflicts: List[Dict[str, Any]] = []
        for other in active_locks:
            other_region: Region = (int(other["offset"]), int(other["length"]))
            mode_conflict = exclusive or bool(other.get("exclusive"))
            if mode_conflict and regions_overlap(region, other_region):
                conflicts.append(other)
        if conflicts:
            self.flag(
                V_LOCK_CONFLICT,
                t,
                target=target,
                lock_id=lock_id,
                client=client,
                region=list(region),
                conflicting_locks=[item.get("id") for item in conflicts],
            )
        return conflicts

    # -- memory budgets ----------------------------------------------------
    def check_memory_snapshot(self, registry_snapshot: Dict[str, Any]) -> None:
        max_entries = registry_snapshot.get("max_entries")
        max_bytes = registry_snapshot.get("max_bytes")
        if max_entries is not None and registry_snapshot.get("peak_entries", 0) > max_entries:
            self.flag(
                V_CAP_BREACH,
                0,
                registry=registry_snapshot.get("name"),
                metric="entries",
                peak=registry_snapshot.get("peak_entries"),
                limit=max_entries,
            )
        if max_bytes is not None and registry_snapshot.get("peak_bytes", 0) > max_bytes:
            self.flag(
                V_CAP_BREACH,
                0,
                registry=registry_snapshot.get("name"),
                metric="bytes",
                peak=registry_snapshot.get("peak_bytes"),
                limit=max_bytes,
            )

    def summary(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for violation in self.violations:
            counts[violation["code"]] = counts.get(violation["code"], 0) + 1
        return counts
