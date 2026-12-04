"""Send synthetic HTTP events to a running VoiceGuard API and report timings."""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import math
import platform
import statistics
import time
import urllib.error
import urllib.request
import uuid


def post_event(base_url: str, index: int) -> float:
    payload = {
        "event_id": f"benchmark-event-{uuid.uuid4().hex}",
        "call_id": f"benchmark-call-{index}-{uuid.uuid4().hex}",
        "sequence": 1,
        "event_type": "CALL_STARTED",
    }
    request = urllib.request.Request(
        f"{base_url.rstrip('/')}/events",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            body = json.loads(response.read().decode("utf-8"))
            if response.status != 200 or body.get("decision") != "ALLOW":
                raise RuntimeError(f"Unexpected API response: {body}")
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {error.code}: {detail}") from error
    return time.perf_counter() - started


def percentile(samples: list[float], value: float) -> float:
    ordered = sorted(samples)
    rank = max(1, math.ceil(value * len(ordered)))
    return ordered[rank - 1] * 1000


def run_benchmark(base_url: str, request_count: int, concurrency: int) -> None:
    if request_count < 1:
        raise ValueError("request_count must be at least 1")
    if concurrency < 1:
        raise ValueError("concurrency must be at least 1")

    latencies: list[float] = []
    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [
            executor.submit(post_event, base_url, index)
            for index in range(request_count)
        ]
        for future in as_completed(futures):
            latencies.append(future.result())
    elapsed = time.perf_counter() - started
    throughput = len(latencies) / elapsed

    print("VoiceGuard HTTP benchmark (measured run)")
    print(f"API: {base_url}")
    print(f"Requests: {len(latencies)}")
    print(f"Concurrency: {concurrency}")
    print(f"Elapsed seconds: {elapsed:.3f}")
    print(f"Throughput requests/second: {throughput:.2f}")
    print(f"Latency p50 ms: {percentile(latencies, 0.50):.2f}")
    print(f"Latency p95 ms: {percentile(latencies, 0.95):.2f}")
    print(f"Latency p99 ms: {percentile(latencies, 0.99):.2f}")
    print(f"Latency mean ms: {statistics.mean(latencies) * 1000:.2f}")
    print(f"Python: {platform.python_version()}")
    print(f"Platform: {platform.platform()}")
    print(f"Processor: {platform.processor() or 'not reported by operating system'}")
    print(f"Logical CPUs: {__import__('os').cpu_count() or 'not reported'}")
    print("Assumptions: local HTTP, SQLite, unique CALL_STARTED events, no real tools.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--requests", type=int, default=300)
    parser.add_argument("--concurrency", type=int, default=8)
    args = parser.parse_args()
    run_benchmark(args.base_url, args.requests, args.concurrency)


if __name__ == "__main__":
    main()
