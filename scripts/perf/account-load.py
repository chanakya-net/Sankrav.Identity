"""Synthetic HTTPS smoke and soak workload on the isolated sankrav-account-local Compose project."""
import http.client
import json
import re
import secrets
import socket
import ssl
import statistics
import subprocess
import time
import urllib.parse
import urllib.request
from collections import defaultdict
from http.cookies import SimpleCookie

COMPOSE = ["docker", "compose", "-p", "sankrav-account-local"]
CTX = ssl.create_default_context(cafile=".local-certs/sankrav-local-ca.pem")
HOST = "accounts.sankrav.test"
PASSWORD = secrets.token_urlsafe(24)
samples = defaultdict(list)
snapshots = []


def sample():
    rows = subprocess.check_output(COMPOSE + [
        "exec", "-T", "identity-postgres", "psql", "-At", "-U", "postgres", "sankrav_identity", "-c",
        "select (select count(*) from account_limit),(select count(*) from account_challenge),"
        "(select count(*) from account_delivery)"], text=True)
    memory = {}
    for service in ("host", "worker"):
        memory[service] = int(subprocess.check_output(COMPOSE + [
            "exec", "-T", "identity-" + service, "cat", "/sys/fs/cgroup/memory.current"], text=True))
    snapshots.append(dict(seconds=round(time.monotonic()-start), memoryBytes=memory,
                          limitChallengeDelivery=list(map(int, rows.strip().split("|")))))


def get_code(email):
    def read(path):
        with urllib.request.urlopen("http://127.0.0.1:8125/api/v1/" + path, timeout=3) as response:
            return json.load(response)
    for _ in range(40):
        for entry in read("messages")["messages"]:
            if entry["To"][0]["Address"] == email:
                body = read("message/" + entry["ID"])["Text"]
                return re.search(r"code: (\d{6})", body).group(1)
        time.sleep(.15)
    raise RuntimeError("Local mail timeout")


def post(page, values, operation):
    client = http.client.HTTPSConnection(HOST, 8443, context=CTX, timeout=5)
    with socket.create_connection(("127.0.0.1", 8443), timeout=5) as sock:
        client.sock = CTX.wrap_socket(sock, server_hostname=HOST)
        try:
            client.request("GET", "/Account/" + page)
            response = client.getresponse()
            jar = SimpleCookie()
            for name, value in response.getheaders():
                if name.lower() == "set-cookie":
                    jar.load(value)
            html = response.read().decode()
            token = re.search(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"', html).group(1)
            values["__RequestVerificationToken"] = token
            headers = {"Content-Type": "application/x-www-form-urlencoded",
                       "Cookie": "; ".join(k + "=" + v.value for k, v in jar.items())}
            begin = time.perf_counter()
            client.request("POST", "/Account/" + page, urllib.parse.urlencode(values), headers)
            response = client.getresponse()
            data = response.read()
            elapsed = 1000*(time.perf_counter()-begin)
            if response.status not in (200, 302):
                raise RuntimeError(f"{operation} returned {response.status}")
            if operation == "verify":
                assert b"All set" in data
            elif operation == "reject":
                assert b"Unable to sign in" in data
            else:
                assert response.status == 302
            samples[operation].append(elapsed)
            return response.getheader("Location")
        finally:
            client.close()


start = time.monotonic()
sample()
for iteration in range(40):
    email = "load-" + secrets.token_hex(8) + "@sankrav.test"
    redirect = post("Create", dict(name="Synthetic", destination=email, language="en",
                                   accepted="true", password=PASSWORD), "enroll")
    key = urllib.parse.parse_qs(urllib.parse.urlsplit(redirect).query)["id"][0]
    post("Verify", dict(id=key, purpose="Enrollment", value=get_code(email)), "verify")
    post("SignIn", dict(identifier=email, password=PASSWORD), "password")
    post("SignIn", dict(identifier=email, password="incorrect"), "reject")
    time.sleep(max(0, start + 5*(iteration+1) - time.monotonic()))
    if iteration % 5 == 4:
        sample()
metrics = {}
for name, values in samples.items():
    ordered = sorted(values)
    metrics[name] = dict(n=len(values), median=statistics.median(values), p95=ordered[37],
                         p99=ordered[39], sequentialPerSecond=1000/statistics.mean(values))
print(json.dumps(dict(postMilliseconds=metrics, samples=snapshots), indent=2))
