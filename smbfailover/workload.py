"""Deterministic background load generation and latency sampling.

The correctness timeline is driven by explicit scenario events. The SLO
question ("does failover keep throughput at >=75% of baseline and P99
growth <=20%?") needs a steady load stream; this module generates one with
a seeded xorshift RNG (no wall clock, no third-party deps) and replays it
through a per-client FIFO service ledger. Resource waits produced by the
protocol engine (migration window, lease-break and lock arbitration
intervals) are injected through ``wait_fn``.
"""

from __future__ import annotations

import heapq
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from .model import WorkloadSpec


def seeded_rng(seed: int) -> Callable[[], float]:
    """Deterministic xorshift32 returning values in [0, 1)."""
    state = int(seed) & 0xFFFFFFFF or 0x9E3779B9

    def random() -> float:
        nonlocal state
        state = (state + 0x6D2B79F5) & 0xFFFFFFFF
        value = state
        value ^= (value << 13) & 0xFFFFFFFF
        value ^= value >> 17
        value ^= (value << 5) & 0xFFFFFFFF
        state = value & 0xFFFFFFFF
        return (state / 4294967296.0)

    return random


@dataclass
class LoadRequest:
    seq: int
    t: int
    client: str
    target: str
    op: str  # read | write
    bytes: int
    base_ms: float
    cache_backed: bool = False
    stream_index: int = 0


@dataclass
class LoadSample:
    seq: int
    t: int
    client: str
    target: str
    op: str
    bytes: int
    wait_ms: float
    queue_ms: float
    service_ms: float
    latency_ms: float
    status: str = "ok"

    def as_dict(self) -> dict:
        return {
            "seq": self.seq,
            "t": self.t,
            "client": self.client,
            "target": self.target,
            "op": self.op,
            "bytes": self.bytes,
            "wait_ms": round(self.wait_ms, 3),
            "queue_ms": round(self.queue_ms, 3),
            "service_ms": round(self.service_ms, 3),
            "latency_ms": round(self.latency_ms, 3),
            "status": self.status,
        }


def service_time_ms(op: str, size_bytes: int, latency_cfg: Dict[str, float], rng: Callable[[], float]) -> float:
    """Documented deterministic service-cost model (all constants are inputs)."""
    bandwidth = max(1.0, float(latency_cfg.get("bandwidth_bytes_per_ms", 4096.0)))
    transfer = size_bytes / bandwidth
    jitter = rng() * float(latency_cfg.get("jitter_ms", 0.35))
    if op == "write":
        base = float(latency_cfg.get("write_ms", 2.2))
    else:
        base = float(latency_cfg.get("read_ms", 1.1))
    return base + transfer + jitter


def generate_load_requests(spec: WorkloadSpec, latency_cfg: Optional[Dict[str, float]] = None) -> List[LoadRequest]:
    """Generate the steady-state request stream described by ``spec``."""
    latency_cfg = latency_cfg or {}
    rng = seeded_rng(spec.seed)
    requests: List[LoadRequest] = []
    seq = 0
    for stream_index, stream in enumerate(spec.streams):
        count = int(round(stream["rate_ops_s"] * spec.duration_ms / 1000.0))
        count = max(count, 1)
        spacing = spec.duration_ms / count
        for i in range(count):
            center = spec.start_ms + i * spacing
            jitter_limit = min(spacing * 0.25, 2.0)
            jitter = (rng() * 2.0 - 1.0) * jitter_limit
            arrive = int(round(center + jitter))
            arrive = max(spec.start_ms, arrive)
            is_write = rng() < float(stream.get("write_fraction", 0.2))
            op = "write" if is_write else "read"
            avg_bytes = int(stream.get("avg_bytes", 512))
            size = max(1, int(avg_bytes * (0.5 + rng())))
            if stream.get("cache_backed"):
                base_ms = float(latency_cfg.get("cache_ms", 0.05)) + rng() * 0.02
            else:
                base_ms = service_time_ms(op, size, latency_cfg, rng)
            requests.append(
                LoadRequest(
                    seq=seq,
                    t=arrive,
                    client=str(stream["client"]),
                    target=str(stream["target"]),
                    op=op,
                    bytes=size,
                    base_ms=round(base_ms, 4),
                    cache_backed=bool(stream.get("cache_backed", False)),
                    stream_index=stream_index,
                )
            )
            seq += 1
    requests.sort(key=lambda item: (item.t, item.seq))
    return requests


def percentile(values: List[float], p: float) -> float:
    """Linear-interpolated percentile (p in [0, 1]); empty input -> 0."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    position = p * (len(ordered) - 1)
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] * (1.0 - fraction) + ordered[upper] * fraction


@dataclass
class RunResult:
    mode: str
    samples: List[LoadSample]
    request_count: int
    completed: int
    throughput_ops_s: float
    p50_ms: float
    p99_ms: float
    max_latency_ms: float
    span_ms: float
    failures: int = 0

    def metrics(self) -> Dict[str, Any]:
        return {
            "mode": self.mode,
            "requests": self.request_count,
            "completed": self.completed,
            "failures": self.failures,
            "throughput_ops_s": round(self.throughput_ops_s, 3),
            "p50_latency_ms": round(self.p50_ms, 4),
            "p99_latency_ms": round(self.p99_ms, 4),
            "max_latency_ms": round(self.max_latency_ms, 4),
            "span_ms": round(self.span_ms, 2),
        }


WaitFn = Callable[[LoadRequest], int]
OverheadFn = Callable[[LoadRequest], float]


def run_load(
    requests: List[LoadRequest],
    mode: str,
    wait_fn: Optional[WaitFn] = None,
    overhead_fn: Optional[OverheadFn] = None,
    concurrency: int = 16,
) -> RunResult:
    """Replay requests through a per-client bounded-concurrency ledger.

    Each client connection may have up to ``concurrency`` outstanding
    requests (SMB2 credits / server worker pool); different clients progress
    independently so one slow resource does not create cross-client
    head-of-line blocking. Resource waits (failover migration, break and
    lock arbitration) delay the point at which a request becomes ready.
    """
    worker_heaps: Dict[str, List[float]] = {}
    samples: List[LoadSample] = []
    completed = 0
    failures = 0
    for request in requests:
        wait_ms = float(wait_fn(request)) if wait_fn else 0.0
        overhead_ms = float(overhead_fn(request)) if overhead_fn else 0.0
        ready_at = request.t + wait_ms
        heap = worker_heaps.setdefault(request.client, [])
        if len(heap) < concurrency:
            start_at = float(ready_at)
        else:
            earliest_worker_free = heapq.heappop(heap)
            start_at = max(float(ready_at), earliest_worker_free)
        service_ms = request.base_ms + overhead_ms
        finish_at = start_at + service_ms
        heapq.heappush(heap, finish_at)
        queue_ms = max(0.0, start_at - max(float(request.t), ready_at))
        latency_ms = finish_at - request.t
        status = "ok"
        samples.append(
            LoadSample(
                seq=request.seq,
                t=request.t,
                client=request.client,
                target=request.target,
                op=request.op,
                bytes=request.bytes,
                wait_ms=wait_ms,
                queue_ms=queue_ms,
                service_ms=service_ms,
                latency_ms=latency_ms,
                status=status,
            )
        )
        completed += 1
    latencies = [sample.latency_ms for sample in samples]
    first_arrival = requests[0].t if requests else 0
    last_finish = max(
        (sample.t + sample.latency_ms for sample in samples), default=float(first_arrival)
    )
    span_ms = max(1.0, last_finish - first_arrival)
    throughput = completed / (span_ms / 1000.0)
    return RunResult(
        mode=mode,
        samples=samples,
        request_count=len(requests),
        completed=completed,
        throughput_ops_s=throughput,
        p50_ms=percentile(latencies, 0.50),
        p99_ms=percentile(latencies, 0.99),
        max_latency_ms=max(latencies, default=0.0),
        span_ms=span_ms,
        failures=failures,
    )


def subset_samples(samples: List[LoadSample], targets: List[str]) -> List[LoadSample]:
    target_set = set(targets)
    return [sample for sample in samples if sample.target in target_set]
