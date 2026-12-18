#!/usr/bin/env python3
"""PM6/PM13 load and soak harness for Sankrav.Identity Host and Worker containers."""
import argparse
import json
import statistics
import subprocess
import sys
import time
import urllib.request


def percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, max(0, int(round((pct / 100.0) * len(sorted_values) + 0.5)) - 1))
    return sorted_values[idx]


def sample_url(url: str, count: int) -> dict[str, float]:
    latencies_ms: list[float] = []
    start_total = time.perf_counter()
    for _ in range(count):
        t0 = time.perf_counter()
        with urllib.request.urlopen(url, timeout=5) as resp:
            if resp.status != 200:
                raise RuntimeError(f"Unexpected status {resp.status} for {url}")
            resp.read()
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
    elapsed = time.perf_counter() - start_total
    latencies_ms.sort()
    return {
        "count": count,
        "median_ms": round(statistics.median(latencies_ms), 3),
        "p95_ms": round(percentile(latencies_ms, 95), 3),
        "p99_ms": round(percentile(latencies_ms, 99), 3),
        "rps": round(count / elapsed, 2) if elapsed > 0 else 0.0,
    }


def read_container_mem_mib(service_name: str) -> float | None:
    try:
        cid = subprocess.check_output(
            ["docker", "compose", "ps", "-q", service_name], text=True
        ).strip()
        if not cid:
            return None
        raw = subprocess.check_output(
            ["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", cid], text=True
        ).strip()
        used = raw.split("/")[0].strip()
        if used.endswith("GiB"):
            return round(float(used[:-3]) * 1024.0, 2)
        if used.endswith("MiB"):
            return round(float(used[:-3]), 2)
        if used.endswith("KiB"):
            return round(float(used[:-3]) / 1024.0, 2)
    except Exception:
        return None
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Run smoke or soak profile against Identity host and worker.")
    parser.add_argument("--host-url", default="http://127.0.0.1:5100")
    parser.add_argument("--worker-url", default="http://127.0.0.1:5101")
    parser.add_argument("--requests", type=int, default=200)
    parser.add_argument("--soak-seconds", type=int, default=15)
    parser.add_argument("--host-limit-mib", type=float, default=256.0)
    parser.add_argument("--worker-limit-mib", type=float, default=128.0)
    parser.add_argument("--out", help="Optional JSON report output path.")
    args = parser.parse_args()

    # Warmup
    sample_url(f"{args.host_url}/.well-known/openid-configuration", 10)
    sample_url(f"{args.host_url}/health/ready", 10)
    sample_url(f"{args.worker_url}/health/ready", 10)

    host_mem_rest = read_container_mem_mib("identity-host")
    worker_mem_rest = read_container_mem_mib("identity-worker")

    discovery = sample_url(f"{args.host_url}/.well-known/openid-configuration", args.requests)
    host_ready = sample_url(f"{args.host_url}/health/ready", args.requests)
    worker_ready = sample_url(f"{args.worker_url}/health/ready", args.requests)

    soak_samples = []
    soak_end = time.monotonic() + args.soak_seconds
    while time.monotonic() < soak_end:
        sample_url(f"{args.host_url}/.well-known/openid-configuration", 25)
        sample_url(f"{args.host_url}/health/ready", 25)
        sample_url(f"{args.worker_url}/health/ready", 25)
        soak_samples.append({
            "ts": round(time.time(), 1),
            "host_mib": read_container_mem_mib("identity-host"),
            "worker_mib": read_container_mem_mib("identity-worker"),
        })
        time.sleep(1)

    report = {
        "discovery": discovery,
        "host_readiness": host_ready,
        "worker_readiness": worker_ready,
        "memory_mib": {
            "host_at_rest": host_mem_rest,
            "worker_at_rest": worker_mem_rest,
            "host_peak": max((s["host_mib"] for s in soak_samples if s["host_mib"] is not None), default=host_mem_rest),
            "worker_peak": max((s["worker_mib"] for s in soak_samples if s["worker_mib"] is not None), default=worker_mem_rest),
            "host_budget_mib": args.host_limit_mib,
            "worker_budget_mib": args.worker_limit_mib,
        },
        "soak_samples": soak_samples,
    }

    print(json.dumps(report, indent=2))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)

    host_peak = report["memory_mib"]["host_peak"]
    worker_peak = report["memory_mib"]["worker_peak"]
    if host_peak is not None and host_peak > args.host_limit_mib:
        print(f"FAIL: host peak {host_peak} MiB exceeds budget {args.host_limit_mib} MiB", file=sys.stderr)
        return 1
    if worker_peak is not None and worker_peak > args.worker_limit_mib:
        print(f"FAIL: worker peak {worker_peak} MiB exceeds budget {args.worker_limit_mib} MiB", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
