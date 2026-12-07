"""Local synthetic microbenchmarks. No backend/network latency or customer data."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import platform
import statistics
import tempfile
import time
import tracemalloc
from mcpsentry.audit import Audit
from mcpsentry.dlp import OutboundInspector
from mcpsentry.protections import inspect_response
from mcpsentry.security import Guard


def measure(fn, iterations):
    samples = []
    for _ in range(iterations):
        start = time.perf_counter_ns()
        fn()
        samples.append((time.perf_counter_ns() - start) / 1e6)
    ordered = sorted(samples)
    return {
        "iterations": iterations,
        "median_ms": round(statistics.median(samples), 4),
        "p95_ms": round(ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))], 4),
        "operations_per_second": round(1000 / statistics.mean(samples), 2),
    }


def run(n):
    inspector = OutboundInspector({})
    guard = Guard({"default": "allow", "cross_call": {"enabled": False}})
    request = {"text": "The build completed successfully. " * 16}
    response = {"content": [{"type": "text", "text": request["text"]}]}
    tasks = {
        "request_inspection": lambda: inspector.inspect("fixture__read", request),
        "response_inspection": lambda: inspect_response("fixture__read", response, {}),
        "secret_detection": lambda: inspector.inspect(
            "fixture__read", {"text": "SENTRY_FAKE_SECRET_BENCHMARK_123456"}
        ),
        "pii_detection": lambda: inspector.inspect(
            "fixture__read", {"text": "person@example.test"}
        ),
        "policy_and_inspection": lambda: guard.inspect_call("fixture__read", request),
        "large_payload_64k": lambda: inspector.inspect(
            "fixture__read", {"text": "ordinary prose " * 4369}
        ),
    }
    results = {
        name: measure(fn, n if "large" not in name else min(n, 20))
        for name, fn in tasks.items()
    }
    with tempfile.TemporaryDirectory() as state:
        audit = Audit(state)
        results["audit_sqlite_commit"] = measure(
            lambda: audit.record(
                "call_finished", "fixture__read", "allow", "completed"
            ),
            n,
        )
        audit.db.close()
    tracemalloc.start()
    tasks["large_payload_64k"]()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    def independent_session(_):
        local = OutboundInspector({})
        for _ in range(n):
            local.inspect("fixture__read", request)

    start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(independent_session, range(4)))
    return {
        "method": "synthetic-v1",
        "python": platform.python_version(),
        "system": platform.system(),
        "machine": platform.machine(),
        "results": results,
        "large_payload_python_peak_bytes": peak,
        "four_independent_inspectors_ops_per_second": round(
            4 * n / (time.perf_counter() - start), 2
        ),
        "scope": "Microbenchmarks; concurrent inspectors are not end-to-end MCP sessions; tracemalloc excludes native allocations",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--iterations", type=int, default=100)
    args = parser.parse_args()
    if not 1 <= args.iterations <= 10000:
        parser.error("iterations must be between 1 and 10000")
    print(json.dumps(run(args.iterations), indent=2))
