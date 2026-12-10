"""SMB lease / oplock / durable-handle transparent-failover validator.

A deterministic, stdlib-only simulator and invariant checker for the
failover window described in the task: file leases, oplocks, directory
leases and persistent durable handles migrate together while a fenced old
node still holds some client connections.

The package never opens sockets or touches a real SMB stack; every protocol
interaction is an explicit event in a JSON scenario and every safety
property is checked on the simulated state.
"""

from .model import (
    DURABLE_V1,
    DURABLE_V2,
    PERSISTENT_V2,
    OPLOCK_BATCH,
    OPLOCK_EXCLUSIVE,
    OPLOCK_NONE,
    OPLOCK_READ,
    Scenario,
    ScenarioError,
    load_scenario,
)
from .limits import Admission, BoundedCache, BoundedRegistry, Limit
from .authority import InvariantMonitor
from .workload import LoadRequest, RunResult, generate_load_requests, run_load
from .slo import SloGate, evaluate_slo, percentile
from .engine import FailoverEngine, Report, run_scenario

__version__ = "1.0.0"

__all__ = [
    "DURABLE_V1",
    "DURABLE_V2",
    "PERSISTENT_V2",
    "OPLOCK_BATCH",
    "OPLOCK_EXCLUSIVE",
    "OPLOCK_NONE",
    "OPLOCK_READ",
    "Scenario",
    "ScenarioError",
    "load_scenario",
    "Admission",
    "BoundedCache",
    "BoundedRegistry",
    "Limit",
    "InvariantMonitor",
    "LoadRequest",
    "RunResult",
    "generate_load_requests",
    "run_load",
    "SloGate",
    "evaluate_slo",
    "percentile",
    "FailoverEngine",
    "Report",
    "run_scenario",
    "__version__",
]
