"""Run against the live isolated HTTPS Compose stack to verify Stage 5 PM10 (page-mix latency) and PM11 (all-locale soak)."""
import http.cookiejar
import json
import re
import secrets
import ssl
import subprocess
import time
import urllib.parse
import urllib.request

BASE = "https://accounts.sankrav.test:8443"
LOCALES = ["en-IN", "hi-IN", "ta-IN", "te-IN", "bn-IN", "ml-IN", "kn-IN", "mr-IN", "gu-IN"]
EMAIL = f"portal-soak-{secrets.token_hex(5)}@sankrav.test"
PASSWORD = secrets.token_urlsafe(24)


def docker_mem(service):
    cid = subprocess.check_output(["docker", "compose", "ps", "-q", service], text=True, timeout=10).strip()
    out = subprocess.check_output(
        ["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", cid],
        text=True,
        timeout=10,
    ).strip()
    return out


def curl_req(url, cookie_jar_path, method="GET", form=None):
    cmd = [
        "curl", "--silent", "--show-error", "--noproxy", "*",
        "--resolve", "accounts.sankrav.test:8443:127.0.0.1",
        "--cacert", ".local-certs/sankrav-local-ca.pem",
        "-b", cookie_jar_path, "-c", cookie_jar_path,
        "-w", "\n%{http_code} %{time_total}",
    ]
    if method == "POST":
        cmd += ["-X", "POST", "-H", "Content-Type: application/x-www-form-urlencoded", "--data", urllib.parse.urlencode(form or {})]
    cmd.append(url)
    out = subprocess.check_output(cmd, text=True, timeout=15)
    body, meta = out.rsplit("\n", 1)
    code_s, sec_s = meta.split()
    return int(code_s), float(sec_s) * 1000.0, body


def extract_token(html):
    m = re.search(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"', html)
    if not m:
        raise RuntimeError("Missing antiforgery token")
    return m.group(1)


def wait_for_email_code(email):
    for _ in range(60):
        with urllib.request.urlopen("http://127.0.0.1:8125/api/v1/messages", timeout=5) as r:
            msgs = json.load(r)["messages"]
        for item in msgs:
            if item["To"][0]["Address"] == email:
                with urllib.request.urlopen("http://127.0.0.1:8125/api/v1/message/" + item["ID"], timeout=5) as mr:
                    text = json.load(mr)["Text"]
                m = re.search(r"\b(\d{6})\b", text.splitlines()[0])
                if m:
                    return m.group(1)
        time.sleep(0.2)
    raise RuntimeError("Mailpit code timed out")


def pct(samples, p):
    s = sorted(samples)
    idx = min(len(s) - 1, int(len(s) * p))
    return round(s[idx], 2)


def main():
    jar = f"/tmp/sankrav-portal-soak-{secrets.token_hex(4)}.cookies"
    mem_before = docker_mem("identity-host")

    # 1. Create and verify a synthetic account
    code, _, html = curl_req(f"{BASE}/Account/Create", jar)
    assert code == 200, code
    code, _, _ = curl_req(f"{BASE}/Account/Create", jar, method="POST", form={
        "__RequestVerificationToken": extract_token(html),
        "phone": "false",
        "name": "Portal Soak User",
        "language": "en-IN",
        "destination": EMAIL,
        "password": PASSWORD,
        "accepted": "true",
    })
    assert code == 302, code
    # Fetch verify challenge id from DB via docker compose postgres
    cid = subprocess.check_output([
        "docker", "compose", "exec", "-T", "identity-postgres", "psql", "-XAtq",
        "-U", "identity_host_runtime", "sankrav_identity", "-c",
        "SELECT id FROM public.account_challenge ORDER BY issued DESC LIMIT 1"
    ], text=True, timeout=10).strip()
    otp = wait_for_email_code(EMAIL)
    _, _, vhtml = curl_req(f"{BASE}/Account/Verify?id={cid}&purpose=Enrollment", jar)
    code, _, _ = curl_req(f"{BASE}/Account/Verify", jar, method="POST", form={
        "__RequestVerificationToken": extract_token(vhtml),
        "id": cid,
        "purpose": "Enrollment",
        "value": otp,
    })
    assert code == 200, code

    # 2. Sign in to establish authenticated session cookie
    _, _, shtml = curl_req(f"{BASE}/Account/SignIn", jar)
    code, _, _ = curl_req(f"{BASE}/Account/SignIn", jar, method="POST", form={
        "__RequestVerificationToken": extract_token(shtml),
        "identifier": EMAIL,
        "password": PASSWORD,
    })
    assert code == 302, code

    # 3. Warm all 9 locales once
    for loc in LOCALES:
        c, _, _ = curl_req(f"{BASE}/Account/SignIn?lang={loc}", jar)
        assert c == 200
    mem_warm = docker_mem("identity-host")

    # 4. Timed mix across all 9 locales (public SignIn + authenticated Home/Personal/Security/Devices/Review)
    signin_ms = []
    auth_ms = []
    t_start = time.perf_counter()
    for rnd in range(5):
        for loc in LOCALES:
            c, ms, _ = curl_req(f"{BASE}/Account/SignIn?lang={loc}", jar)
            assert c == 200
            signin_ms.append(ms)
            for path in ("/Account", "/Account/PersonalDetails", "/Account/Security", "/Account/Devices", "/Account/Review"):
                c, ms, _ = curl_req(f"{BASE}{path}?lang={loc}", jar)
                assert c == 200, f"{path}?lang={loc} -> {c}"
                auth_ms.append(ms)
    elapsed = time.perf_counter() - t_start
    mem_after = docker_mem("identity-host")

    total_reqs = len(signin_ms) + len(auth_ms)
    summary = {
        "totalRequests": total_reqs,
        "throughputReqPerSec": round(total_reqs / elapsed, 2),
        "signInMs": {"p50": pct(signin_ms, 0.5), "p95": pct(signin_ms, 0.95), "p99": pct(signin_ms, 0.99)},
        "authenticatedPagesMs": {"p50": pct(auth_ms, 0.5), "p95": pct(auth_ms, 0.95), "p99": pct(auth_ms, 0.99)},
        "hostMemory": {"before": mem_before, "afterLocaleWarm": mem_warm, "afterSoak": mem_after},
    }
    print(json.dumps(summary, indent=2))
    assert summary["signInMs"]["p95"] < 20.0, f"SignIn p95 {summary['signInMs']['p95']} >= 20ms"
    assert summary["authenticatedPagesMs"]["p95"] < 50.0, f"Auth p95 {summary['authenticatedPagesMs']['p95']} >= 50ms"
    print("Stage 5 portal load & 9-locale soak PASSED")


if __name__ == "__main__":
    main()
