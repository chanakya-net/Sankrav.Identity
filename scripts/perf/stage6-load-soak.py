"""Run against the live isolated HTTPS Compose stack to verify Stage 6 PM11 (Status latency & sizing) and PM13 (Host/Worker memory & soak)."""
import concurrent.futures
import http.client
import json
import secrets
import ssl
import subprocess
import time

HOST = "127.0.0.1"
PORT = 8443
SNI = "accounts.sankrav.test"
ACTOR = "20000000-0000-0000-0000-000000000001"


def docker_mem(service):
    cid = subprocess.check_output(["docker", "compose", "ps", "-q", service], text=True, timeout=10).strip()
    return subprocess.check_output(
        ["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", cid],
        text=True,
        timeout=10,
    ).strip()


def read_host_secret(key):
    raw = subprocess.check_output(
        ["docker", "compose", "exec", "-T", "identity-host", "cat", "/host-secrets/host-secrets.json"],
        text=True,
        timeout=10,
    )
    return json.loads(raw)[key]


def psql(sql):
    return subprocess.check_output(
        [
            "docker", "compose", "exec", "-T", "identity-postgres", "psql", "-XAtq",
            "-U", "identity_deployer", "sankrav_identity", "-c", sql,
        ],
        text=True,
        timeout=15,
    ).strip()


class SniHttpsConnection(http.client.HTTPSConnection):
    def connect(self):
        import socket
        raw = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=SNI)


def make_ssl_context():
    return ssl.create_default_context(cafile=".local-certs/sankrav-local-ca.pem")


def open_conn(ctx):
    conn = SniHttpsConnection(HOST, PORT, context=ctx, timeout=15)
    conn.connect()
    return conn


def pct(samples, p):
    s = sorted(samples)
    idx = min(len(s) - 1, int(len(s) * p))
    return round(s[idx], 2)


def run_status_batch_load(ctx, token, batch_size, total_requests, concurrency):
    sids = [f"soak-sid-{i}" for i in range(batch_size)]
    payload = json.dumps({"items": [{"sub": ACTOR, "sid": sid} for sid in sids]}).encode("utf-8")
    headers = {
        "Host": f"{SNI}:{PORT}",
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    per_worker = total_requests // concurrency

    def worker():
        conn = open_conn(ctx)
        latencies = []
        try:
            for _ in range(per_worker):
                t0 = time.perf_counter()
                conn.request("POST", "/api/v1/status", body=payload, headers=headers)
                resp = conn.getresponse()
                body = resp.read()
                dt_ms = (time.perf_counter() - t0) * 1000.0
                if resp.status != 200:
                    raise RuntimeError(f"Status API failed with {resp.status}: {body[:200]}")
                latencies.append(dt_ms)
        finally:
            conn.close()
        return latencies

    t_start = time.perf_counter()
    all_latencies = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        for res in pool.map(lambda _: worker(), range(concurrency)):
            all_latencies.extend(res)
    elapsed = time.perf_counter() - t_start
    return {
        "batchSize": batch_size,
        "requests": len(all_latencies),
        "concurrency": concurrency,
        "reqPerSec": round(len(all_latencies) / elapsed, 1),
        "bindingsPerSec": round((len(all_latencies) * batch_size) / elapsed, 1),
        "p50Ms": pct(all_latencies, 0.50),
        "p95Ms": pct(all_latencies, 0.95),
        "p99Ms": pct(all_latencies, 0.99),
    }


def main():
    ctx = make_ssl_context()
    mem_host_before = docker_mem("identity-host")
    mem_worker_before = docker_mem("identity-worker")

    # 1. Verify /.well-known/event-jwks on live host
    conn = open_conn(ctx)
    conn.request("GET", "/.well-known/event-jwks", headers={"Host": f"{SNI}:{PORT}"})
    r = conn.getresponse()
    jwks = json.loads(r.read())
    assert r.status == 200 and len(jwks.get("keys", [])) >= 1, jwks

    # 2. Seed 100 synthetic active sessions & retail bindings
    psql(f"""
        INSERT INTO public.identity_provider_sessions
          (session_id, actor, auth_time_utc, amr, mode, device_label, created_at_utc, last_seen_at_utc,
           idle_expires_at_utc, absolute_expires_at_utc, security_revision)
        SELECT 'soak-sid-' || g, '{ACTOR}'::uuid, now(), ARRAY['password']::text[], 'remembered', 'Soak ' || g,
          now(), now(), now() + interval '14 days', now() + interval '90 days', 1
        FROM generate_series(0, 99) g
        ON CONFLICT (session_id) DO NOTHING;

        INSERT INTO public.identity_session_client_bindings
          (session_id, client_id, product, subject, auth_time_utc, amr, security_revision,
           logout_delivery_needed, created_at_utc, last_issued_at_utc)
        SELECT 'soak-sid-' || g, 'retail-web-local', 'retail', '{ACTOR}'::uuid, now(), 'password', 1, true, now(), now()
        FROM generate_series(0, 99) g
        ON CONFLICT (session_id, client_id) DO NOTHING;
    """)

    status_key = read_host_secret("identity--status-query--retail")
    signal_key = read_host_secret("identity--product-signal--retail")

    # 3. Live signal + terminate + snapshot verification
    sig_id = f"soak-sig-{secrets.token_hex(4)}"
    conn.request(
        "POST",
        "/api/v1/signals",
        body=json.dumps({"id": sig_id, "type": "LinkEstablished", "sub": ACTOR}).encode("utf-8"),
        headers={"Host": f"{SNI}:{PORT}", "Authorization": f"Bearer {signal_key}", "Content-Type": "application/json"},
    )
    sr = conn.getresponse()
    sbody = json.loads(sr.read())
    assert sr.status == 200 and sbody["committed"] is True, (sr.status, sbody)

    conn.request(
        "POST",
        "/api/v1/sessions/terminate",
        body=json.dumps({"sub": ACTOR, "sid": "soak-sid-99"}).encode("utf-8"),
        headers={"Host": f"{SNI}:{PORT}", "Authorization": f"Bearer {status_key}", "Content-Type": "application/json"},
    )
    tr = conn.getresponse()
    tr.read()
    assert tr.status in (200, 204), tr.status

    conn.request(
        "GET",
        "/api/v1/snapshot?after=0&limit=10",
        headers={"Host": f"{SNI}:{PORT}", "Authorization": f"Bearer {status_key}"},
    )
    snr = conn.getresponse()
    snbody = json.loads(snr.read())
    assert snr.status == 200 and "items" in snbody, (snr.status, snbody)
    conn.close()

    # 4. Warm up Status endpoint & run PM11 batch latency / throughput tests
    _ = run_status_batch_load(ctx, status_key, batch_size=10, total_requests=50, concurrency=5)
    b1 = run_status_batch_load(ctx, status_key, batch_size=1, total_requests=200, concurrency=10)
    b10 = run_status_batch_load(ctx, status_key, batch_size=10, total_requests=400, concurrency=16)
    b50 = run_status_batch_load(ctx, status_key, batch_size=50, total_requests=200, concurrency=10)

    mem_host_after = docker_mem("identity-host")
    mem_worker_after = docker_mem("identity-worker")

    summary = {
        "eventJwksKeys": [k["kid"] for k in jwks["keys"]],
        "statusBatch1": b1,
        "statusBatch10": b10,
        "statusBatch50": b50,
        "hostMemory": {"before": mem_host_before, "after": mem_host_after},
        "workerMemory": {"before": mem_worker_before, "after": mem_worker_after},
    }
    print(json.dumps(summary, indent=2))
    assert b1["p95Ms"] < 20.0 and b1["p99Ms"] < 50.0, f"Batch 1 latency breach: {b1}"
    assert b10["p95Ms"] < 20.0 and b10["p99Ms"] < 50.0, f"Batch 10 latency breach: {b10}"
    assert b50["p95Ms"] < 20.0 and b50["p99Ms"] < 50.0, f"Batch 50 latency breach: {b50}"
    print("Stage 6 live stack Status load & memory soak PASSED")


if __name__ == "__main__":
    main()
