#!/usr/bin/env python3
"""Compose and approved Azure test workloads. Retain failed samples alongside successful measurements."""
import argparse
import concurrent.futures
import http.client
import json
import math
import datetime
import os
import platform
import statistics
import subprocess
import time
import urllib.parse
from pathlib import Path


def get_batch(url, count):
    target = urllib.parse.urlsplit(url)
    factory = http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection
    conn = factory(target.netloc, timeout=5)
    times = []
    try:
        for _ in range(count):
            start = time.perf_counter()
            conn.request("GET", target.path)
            response = conn.getresponse()
            response.read()
            if response.status != 200:
                raise RuntimeError(f"HTTP {response.status} for {url}")
            times.append((time.perf_counter() - start) * 1000)
    finally:
        conn.close()
    return times


def sample(pool, url, count, concurrency):
    start = time.perf_counter()
    tasks = [pool.submit(get_batch, url, len(range(n, count, concurrency))) for n in range(concurrency)]
    times = sorted(value for task in tasks for value in task.result())
    elapsed = time.perf_counter() - start
    return dict(count=count, median_ms=round(statistics.median(times), 3),
                p95_ms=round(times[math.ceil(.95 * count) - 1], 3),
                p99_ms=round(times[math.ceil(.99 * count) - 1], 3), rps=round(count/elapsed, 2))


def docker(*cmd):
    return subprocess.check_output(["docker", *cmd], text=True, timeout=15).strip()


def memory(name, limit):
    cid = docker("compose", "ps", "-q", "identity-" + name)
    if not cid:
        raise RuntimeError(f"Missing {name}")
    state = json.loads(docker("inspect", "--format", "{{json .State}}", cid))
    config = docker("inspect", "--format", "{{.RestartCount}} {{.HostConfig.Memory}}", cid).split()
    if not state["Running"] or state["OOMKilled"] or int(config[0]) or int(config[1]) != limit * 2**20:
        raise RuntimeError(f"{name} stopped, restarted, OOM killed or incorrect limit")
    data = docker("exec", cid, "sh", "-ec",
                  "cd /sys/fs/cgroup; cat memory.current memory.peak memory.events; grep '^inactive_file ' memory.stat")
    current, peak, *events = data.splitlines()
    counters = dict(line.split() for line in events)
    if int(counters["oom_kill"]) or int(counters["oom"]) or int(peak) > limit * 2**20:
        raise RuntimeError(f"{name} exceeded memory budget or OOM event")
    return dict(container=cid, working_mib=round((int(current)-int(counters["inactive_file"]))/2**20, 3),
                peak_mib=round(int(peak)/2**20, 3), limit_mib=limit, max_events=int(counters["max"]))


def allocated(key):
    # Send the local fixture key only to the fixed loopback port. Never follow redirects or use proxies.
    conn = http.client.HTTPConnection("127.0.0.1", 5100, timeout=5)
    try:
        conn.request("GET", "/internal/diagnostics/allocated-bytes", headers={
            "X-Internal-Service-Key": key, "X-Internal-Service-Scope": "test-sink"
        })
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f"Allocation probe returned HTTP {response.status}")
        return int(response.read())
    finally:
        conn.close()


def write_report(report, args):
    if args.out:
        target = Path(args.out)
        target.parent.mkdir(exist_ok=True, parents=True)
        target.write_text(json.dumps(report, indent=2) + "\n")


def trends(report, args):
    samples = report["samples"]
    if len(samples) < 3:
        return
    for name in ("host", "worker"):
        points = [r[name]["working_mib"] for r in samples]
        times = [r["elapsed"] for r in samples]
        slope = statistics.linear_regression(times, points).slope
        growth = slope * (times[-1] - times[0])
        report[name + "_trend"] = {
            "first_mib": points[0], "last_mib": points[-1], "max_working_mib": max(points),
            "fitted_growth_mib": round(growth, 3), "slope_mib_per_minute": round(slope * 60, 3),
            "cgroup_peak_mib": samples[-1][name]["peak_mib"],
            "new_max_events": samples[-1][name]["max_events"] - report["rest"][name]["max_events"],
        }
        if growth > args.review_growth_mib:
            note = f"{name} grew by {growth:.2f} MiB over {times[-1]-times[0]:.1f}s (linear fit). Review the time series."
            report["review"].append(note)
            print("::warning::" + note if os.getenv("GITHUB_ACTIONS") else note)


def azure_metrics(resource_id, start, end):
    # Keep each replica separate. A change in replica count must not look like per-process growth.
    response = subprocess.check_output([
        "az", "monitor", "metrics", "list", "--resource", resource_id,
        "--metrics", "WorkingSetBytes", "RestartCount", "UsageNanoCores",
        "--aggregation", "Maximum", "--interval", "1m", "--filter", "revisionName eq '*' and podName eq '*'",
        "--start-time", start, "--end-time", end, "--only-show-errors", "-o", "json"
    ], text=True, timeout=90)
    records = []
    for metric in json.loads(response)["value"]:
        for series in metric["timeseries"]:
            tags = {t["name"]["value"]: t["value"] for t in series.get("metadatavalues", [])}
            values = [[row["timeStamp"], row["maximum"]] for row in series["data"] if row.get("maximum") is not None]
            if values:
                records.append(dict(metric=metric["name"]["value"], tags=tags, maxima=values))
    return records


def run_azure(args, report):
    target = urllib.parse.urlsplit(args.host_url)
    if (target.scheme != "https" or not target.hostname or target.username or target.query or target.fragment
            or target.path not in ("", "/")):
        raise ValueError("An approved HTTPS issuer origin is required")
    if not args.azure_worker_id or not args.azure_host_id or args.soak_seconds < 180:
        raise ValueError("Specify both app resource IDs and at least 180 seconds for one-minute Azure metrics")
    args.host_url = args.host_url.rstrip("/")
    report["profile"] = "azure"
    report["requests_per_endpoint"] = args.requests
    endpoints = dict(discovery=args.host_url + "/.well-known/openid-configuration",
                     host_ready=args.host_url + "/health/ready")
    start = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(args.concurrency) as pool:
        while time.monotonic() - start < args.soak_seconds:
            row = {k: sample(pool, url, args.requests, args.concurrency) for k, url in endpoints.items()}
            row["elapsed"] = round(time.monotonic() - start, 3)
            report["samples"].append(row)
            time.sleep(1)
    end = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    for name, resource in (("host", args.azure_host_id), ("worker", args.azure_worker_id)):
        series = azure_metrics(resource, report["utc"], end)
        report[name + "_metrics"] = series
        if {s["metric"] for s in series} != {"WorkingSetBytes", "RestartCount", "UsageNanoCores"}:
            report["errors"].append(f"{name} incomplete Azure Monitor data")
        for item in series:
            values = item["maxima"]
            if item["metric"] == "RestartCount" and max(v for _, v in values) > values[0][1]:
                report["errors"].append(f"{name} replica restarted")
            if item["metric"] == "WorkingSetBytes" and len(values) >= 2:
                delta = (values[-1][1] - values[0][1]) / 2**20
                item["change_mib"] = round(delta, 3)
                if delta > args.review_growth_mib:
                    report["review"].append(f"{name} replica peak working set increased {delta:.2f} MiB")
    for key in endpoints:
        if any(row[key]["p95_ms"] > args.p95_ms for row in report["samples"]):
            report["errors"].append(f"{key} p95 exceeds {args.p95_ms} ms")
    return int(bool(report["errors"]))


def run(args, report):
    if args.azure_host_id or args.azure_worker_id:
        return run_azure(args, report)
    if args.host_url != "http://127.0.0.1:5100":
        raise ValueError("Compose allocation measurements require the fixed local Host address")
    endpoints = dict(discovery=args.host_url + "/.well-known/openid-configuration",
                     host_ready=args.host_url + "/health/ready", worker_ready=args.worker_url + "/health/ready")
    limits = {"host": args.host_limit_mib, "worker": args.worker_limit_mib}
    with concurrent.futures.ThreadPoolExecutor(args.concurrency) as pool:
        for url in endpoints.values():
            sample(pool, url, 50, args.concurrency)
        for key, limit in limits.items():
            report["rest"][key] = memory(key, limit)
        secret = json.loads(docker("compose", "exec", "-T", "identity-host", "cat",
                                   "/host-secrets/host-secrets.json"))["identity--test-sink--host"]
        allocated(secret)
        for name, url in endpoints.items():
            before = allocated(secret)
            result = sample(pool, url, args.requests, args.concurrency)
            if name != "worker_ready":
                result["process_bytes_per_request"] = (allocated(secret) - before) // args.requests
            report[name] = result
        start = time.monotonic()
        while time.monotonic() - start < args.soak_seconds or len(report["samples"]) < 3:
            item = {k: memory(k, v) for k, v in limits.items()}
            for name, url in endpoints.items():
                item[name] = sample(pool, url, 50, args.concurrency)
            item["elapsed"] = round(time.monotonic() - start, 3)
            report["samples"].append(item)
            time.sleep(1)
    errors = []
    for name in endpoints:
        if max(batch[name]["p95_ms"] for batch in [report, *report["samples"]]) > args.p95_ms:
            errors.append(f"{name} p95 exceeds {args.p95_ms} ms")
    for name in limits:
        samples = report["samples"]
        if any(row[name]["container"] != report["rest"][name]["container"] for row in samples):
            errors.append(f"{name} replaced during run")
    report["errors"] = errors
    return int(bool(errors))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host-url", default="http://127.0.0.1:5100")
    parser.add_argument("--azure-host-id", help="Approved Azure Container App Host resource ID")
    parser.add_argument("--azure-worker-id", help="Approved Azure Container App Worker resource ID")
    parser.add_argument("--worker-url", default="http://127.0.0.1:5101")
    parser.add_argument("--requests", type=int, default=500)
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--soak-seconds", type=int, default=30)
    parser.add_argument("--host-limit-mib", type=int, default=256)
    parser.add_argument("--worker-limit-mib", type=int, default=128)
    parser.add_argument("--p95-ms", type=float, default=100)
    parser.add_argument("--review-growth-mib", type=float, default=16, help="Advisory growth threshold in MiB")
    parser.add_argument("--out")
    options = parser.parse_args()
    def git(*cmd):
        return subprocess.check_output(["git", *cmd], text=True).strip()

    evidence = {
        "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "revision": git("rev-parse", "HEAD"), "dirty": bool(git("status", "--porcelain")),
        "runner": platform.machine(), "concurrency": options.concurrency,
        "requests_per_endpoint": options.requests, "soak_seconds": options.soak_seconds,
        "review_growth_mib": options.review_growth_mib, "p95_limit_ms": options.p95_ms,
        "samples": [], "rest": {}, "errors": [], "review": []
    }
    try:
        result = run(options, evidence)
    except Exception as exc:
        evidence["errors"].append(str(exc))
        raise
    finally:
        if evidence.get("profile") != "azure":
            trends(evidence, options)
        write_report(evidence, options)
        print(json.dumps({k: v for k, v in evidence.items() if k != "samples"}, indent=2))
    raise SystemExit(result)
