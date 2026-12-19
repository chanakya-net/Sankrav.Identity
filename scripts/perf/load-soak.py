#!/usr/bin/env python3
"""Compose and approved Azure test workloads. Retain failed samples alongside successful measurements."""
import argparse
import concurrent.futures
import contextlib
import http.client
import json
import math
import datetime
import os
import platform
import statistics
import subprocess
import time
import threading
import urllib.parse
from pathlib import Path


_clients = threading.local()
METRICS = ("WorkingSetBytes", "RestartCount", "UsageNanoCores")


class HttpFailure(RuntimeError):
    def __init__(self, status):
        self.status = status
        super().__init__(f"HTTP {status}")


class StaleConnection(Exception):
    """The first request on an already open socket failed before a response was available."""

    def __init__(self, error, count, started):
        super().__init__(type(error).__name__)
        self.count = count
        self.started = started


@contextlib.contextmanager
def remote_pool(concurrency):
    caches = []

    def register():
        _clients.connections = {}
        caches.append(_clients.connections)

    try:
        with concurrent.futures.ThreadPoolExecutor(concurrency, initializer=register) as pool:
            yield pool
    finally:
        # The executor has joined every worker, so all remaining sockets can be closed safely.
        for cache in caches:
            for conn in cache.values():
                conn.close()


def get_batch(url, count, persistent=False, retry_started=None):
    target = urllib.parse.urlsplit(url)
    factory = http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection
    if persistent and not hasattr(_clients, "connections"):
        _clients.connections = {}
    connections = _clients.connections if persistent else {}
    if target.netloc not in connections:
        connections[target.netloc] = factory(target.netloc, timeout=5)
    conn = connections[target.netloc]
    was_open = persistent and conn.sock is not None
    times = []
    try:
        for _ in range(count):
            start = retry_started if not times and retry_started is not None else time.perf_counter()
            try:
                conn.request("GET", target.path)
                response = conn.getresponse()
            except (http.client.RemoteDisconnected, BrokenPipeError, ConnectionResetError) as exc:
                # After even one successful GET, a disconnect is an active connection failure.
                if not was_open or times:
                    raise
                raise StaleConnection(exc, count, start) from exc
            if response.status != 200:
                response.close()
                raise HttpFailure(response.status)
            response.read()
            times.append((time.perf_counter() - start) * 1000)
    except (OSError, http.client.HTTPException, RuntimeError, StaleConnection):
        connections.pop(target.netloc, None)
        conn.close()
        raise
    finally:
        if not persistent:
            conn.close()
    return times


def wait_for_responses(tasks):
    concurrent.futures.wait(tasks)
    # Preserve the server status when another connection fails in the same batch.
    errors = [task.exception() for task in tasks]
    for error in errors:
        if isinstance(error, HttpFailure):
            raise error
    for error in errors:
        if error is not None and not isinstance(error, StaleConnection):
            raise error


def sample(pool, url, count, concurrency, persistent=False, reconnects=None):
    start = time.perf_counter()
    tasks = [pool.submit(get_batch, url, len(range(n, count, concurrency)), persistent) for n in range(min(count, concurrency))]
    wait_for_responses(tasks)

    times = []
    retries = []
    for task in tasks:
        error = task.exception()
        if error is None:
            times.extend(task.result())
            continue
        if reconnects is None:
            raise error
        reconnects.append(dict(error=str(error)))
        # One fresh socket per interrupted stream. Include the wait and reconnect in the interrupted GET.
        retries.append(pool.submit(get_batch, url, error.count, False, error.started))
    if retries:
        wait_for_responses(retries)
        for task in retries:
            times.extend(task.result())
    times.sort()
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
        pending = target.with_suffix(target.suffix + ".tmp")
        pending.write_text(json.dumps(report, indent=2) + "\n")
        pending.replace(target)


def trends(report, args):
    samples = report["samples"]
    if report.get("profile") in ("azure", "staging") or len(samples) < 3:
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
        "--top", "1000", "--metrics", *METRICS,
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


def azure_time(instant):
    return instant.astimezone(datetime.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def utc_now():
    return azure_time(datetime.datetime.now(datetime.timezone.utc))


def timestamp(value):
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def pod_name(item):
    tags = {k.lower(): v for k, v in item["tags"].items()}
    if tags.get("podname") and tags.get("revisionname"):
        return tags["revisionname"] + "/" + tags["podname"]
    return None


def coverage_gaps(series, report):
    # Every observed replica must report all three signals through the last full minute.
    # Allow scale-out during the run but never silently truncate a vanished pod.
    first = math.floor(timestamp(report["utc"]) / 60) * 60
    last = math.floor(timestamp(report["ended_utc"]) / 60) * 60 - 60
    buckets = {}
    for item in series:
        pod = pod_name(item)
        if pod and item["metric"] in METRICS:
            values = {timestamp(t) for t, _ in item["maxima"]}
            minutes = {t for t in values if first - 60 <= t <= last}
            if minutes:
                buckets.setdefault(pod, {}).setdefault(item["metric"], set()).update(minutes)
    if not buckets or min(min(points) for pod in buckets.values() for points in pod.values()) > first:
        yield "missing initial minute"
    for pod, signals in buckets.items():
        begin = max(first, min(min(points) for points in signals.values()))
        expected = set(range(int(begin), last + 1, 60))
        for metric in METRICS:
            missing = expected - signals.get(metric, set())
            if missing:
                yield f"{pod} {metric} missing {len(missing)} buckets, first at {int(min(missing))}"


def inspect_metrics(name, series, report, threshold):
    # Use one pre-run baseline per pod, including pods absent from the first timed bucket.
    start = timestamp(report["utc"])
    first_minute = int(start // 60) * 60
    population = {}
    observed = {}
    pod_first = {}
    for item in series:
        pod = pod_name(item)
        if pod and item["metric"] in METRICS:
            for t, _ in item["maxima"]:
                pod_first[pod] = min(pod_first.get(pod, math.inf), timestamp(t))
    fit_start = math.ceil(timestamp(report.get("steady_utc", report["utc"])) / 60) * 60
    fit_end = math.floor(timestamp(report["ended_utc"]) / 60) * 60 if report.get("ended_utc") else math.inf
    for item in series:
        pod = pod_name(item)
        if not pod:
            report["errors"].append(f"{name} missing pod or revision dimensions")
            continue
        values = sorted(item["maxima"], key=lambda pair: timestamp(pair[0]))
        item["maxima"] = values
        points = {timestamp(t): v for t, v in values}
        window = [(t, v) for t, v in points.items() if t >= first_minute]
        if item["metric"] == "RestartCount":
            before = [v for t, v in points.items() if t < first_minute]
            previous = before[-1] if before else 0
            item["restart_baseline"] = previous
            for t in points:
                if t >= first_minute - 60:
                    population.setdefault(t, set()).add(pod)
            counts = [previous, *(value for _, value in window)]
            if any(right > left for left, right in zip(counts, counts[1:])):
                report["errors"].append(f"{name} {pod} restart count increased (baseline {previous})")
            if any(right < left for left, right in zip(counts, counts[1:])):
                report["errors"].append(f"{name} {pod} restart counter reset")
        if not window:
            continue
        observed.setdefault(pod, set()).add(item["metric"])
        if item["metric"] == "WorkingSetBytes":
            window = [(t, v) for t, v in window if fit_start <= t < fit_end]
            if len(window) < 2:
                if math.isfinite(fit_end) and pod_first[pod] > fit_start and pod_first[pod] >= fit_end - 60:
                    report["review"].append(f"{name} {pod} late scale-out, insufficient memory samples for a trend")
                else:
                    report["errors"].append(f"{name} {pod} insufficient memory samples")
                continue
            times = [t - window[0][0] for t, _ in window]
            mib = [v / 2**20 for _, v in window]
            slope = statistics.linear_regression(times, mib).slope
            fitted = slope * times[-1]
            item.update(change_mib=round(mib[-1] - mib[0], 3), slope_mib_per_minute=round(slope * 60, 3),
                        fitted_growth_mib=round(fitted, 3), peak_mib=round(max(mib), 3))
            if max(fitted, mib[-1] - mib[0]) > threshold:
                note = f"{name} {pod} fitted growth {fitted:.2f} MiB, change {mib[-1]-mib[0]:.2f} MiB"
                report["review"].append(note)
                print("::warning::" + note if os.getenv("GITHUB_ACTIONS") else note)
    if report.get("ended_utc"):
        for gap in coverage_gaps(series, report):
            report["errors"].append(f"{name} incomplete time coverage in Azure Monitor: {gap}")
    if not observed or any(not set(METRICS).issubset(metrics) for metrics in observed.values()):
        report["errors"].append(f"{name} incomplete Azure Monitor data")
    previous = None
    last = None
    for minute, pods in sorted(population.items()):
        if last is not None and minute - last > 60:
            report["errors"].append(f"{name} missing restart buckets after {int(last)}")
        if previous is not None and previous != pods:
            removed = sorted(previous - pods)
            added = sorted(pods - previous)
            report["review"].append(f"{name} pod change at {int(minute)}, removed {removed}, added {added}")
            if removed:
                # A scale-in and a crash cannot be distinguished from metrics alone.
                report["errors"].append(f"{name} replica continuity lost for {removed}. Check scaling and revision history.")
        previous, last = pods, minute


def collect_azure(args, report):
    start = datetime.datetime.fromtimestamp(timestamp(report["utc"]), datetime.timezone.utc)
    since = azure_time(start - datetime.timedelta(minutes=5))
    end = report["ended_utc"] = utc_now()
    for name, resource in (("host", args.azure_host_id), ("worker", args.azure_worker_id)):
        series = None
        for attempt in range(3):
            try:
                series = azure_metrics(resource, since, end)
                report[name + "_metrics"] = series
                if attempt == 2 or not any(coverage_gaps(series, report)):
                    break
                time.sleep(30)
            except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as exc:
                if attempt == 2:
                    report["errors"].append(f"{name} metric collection failed ({type(exc).__name__})")
                else:
                    time.sleep(2 ** attempt)
        if series is not None:
            try:
                inspect_metrics(name, series, report, args.review_growth_mib)
            except (ValueError, KeyError, TypeError, IndexError) as exc:
                report["errors"].append(f"{name} metric inspection failed ({type(exc).__name__})")


def remote_batch(pool, url, count, args, report, key, phase):
    batch = dict(endpoint=key, phase=phase, utc=utc_now(), attempts=[])
    started = time.perf_counter()
    try:
        result = sample(pool, url, count, args.concurrency, persistent=True, reconnects=batch["attempts"])
        result["retries"] = len(batch["attempts"])
        if result["retries"]:
            report["recovered_reconnects"].append(batch)
        return result
    except HttpFailure as exc:
        batch["attempts"].append(dict(error="HTTP", status=exc.status))
    except (OSError, http.client.HTTPException) as exc:
        batch["attempts"].append(dict(error=type(exc).__name__))
    batch["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 3)
    report["request_failures"].append(batch)
    return {"count": 0, "failed": True}


def check_reconnects(report, batches):
    recovered = sum(batch["phase"] != "warmup" for batch in report["recovered_reconnects"])
    rate = recovered / batches
    report["reconnect_rate"] = dict(recovered_batches=recovered, measured_batches=batches,
                                    percent=round(rate * 100, 3), review_percent=1, failure_percent=10,
                                    minimum_batches_for_failure=20)
    note = f"{recovered}/{batches} measured batches recovered stale connections ({rate:.2%})"
    if rate > 0.01:
        report["review"].append(note)
        print("::warning::" + note if os.getenv("GITHUB_ACTIONS") else note)
    if batches >= 20 and rate > 0.10:
        report["errors"].append(note + ", exceeded 10% reconnect limit")


def remote_origin(value):
    target = urllib.parse.urlsplit(value)
    if (target.scheme != "https" or not target.hostname or target.username is not None or target.query
            or target.fragment or target.path not in ("", "/")):
        raise ValueError("Supply an HTTPS origin without credentials, query, fragment or path")
    return value.rstrip("/")


def run_remote(args, report):
    azure = bool(args.azure_host_id or args.azure_worker_id)
    if azure and not (args.azure_host_id and args.azure_worker_id and args.soak_seconds >= 180):
        raise ValueError("Specify both app resource IDs and at least 180 seconds for one-minute Azure metrics")
    host = remote_origin(args.host_url)
    endpoints = dict(discovery=host + "/.well-known/openid-configuration", host_ready=host + "/health/ready")
    if args.worker_url != "http://127.0.0.1:5101":
        endpoints["worker_ready"] = remote_origin(args.worker_url) + "/health/ready"
    report.update(profile="azure" if azure else "staging", request_failures=[],
                  recovered_reconnects=[], round_requests=50)
    try:
        with remote_pool(args.concurrency) as pool:
            def measure(count, phase):
                return {k: remote_batch(pool, url, count, args, report, k, phase) for k, url in endpoints.items()}

            report["warmup"] = measure(50, "warmup")
            report.update(measure(args.requests, "burst"))
            report["steady_utc"] = utc_now()
            started = checkpoint = time.monotonic()
            while time.monotonic() - started < args.soak_seconds:
                row = measure(50, "steady")
                now = time.monotonic()
                row["elapsed"] = round(now - started, 3)
                report["samples"].append(row)
                if now - checkpoint >= 60:
                    write_report(report, args)
                    checkpoint = now
                time.sleep(1)
    finally:
        if azure:
            collect_azure(args, report)
    for key in endpoints:
        if any(row[key].get("p95_ms", 0) > args.p95_ms for row in [report, *report["samples"]]):
            report["errors"].append(f"{key} p95 exceeds {args.p95_ms} ms")
    check_reconnects(report, len(endpoints) * (1 + len(report["samples"])))
    failed = len(report["request_failures"])
    if failed:
        noun = "batch" if failed == 1 else "batches"
        report["errors"].append(f"{failed} failed request {noun} due to transport or HTTP errors")
    return int(bool(report["errors"]))


def run(args, report):
    if args.requests < 1 or args.concurrency < 1 or args.soak_seconds < 1:
        raise ValueError("Requests, concurrency and soak duration must be positive")
    if args.azure_host_id or args.azure_worker_id or args.host_url != "http://127.0.0.1:5100":
        return run_remote(args, report)
    if args.worker_url != "http://127.0.0.1:5101":
        raise ValueError("Use an HTTPS Host origin with the remote Worker option")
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
        "utc": utc_now(),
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
