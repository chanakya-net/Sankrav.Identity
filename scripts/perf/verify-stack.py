"""Exercise only the isolated Compose test sinks, using synthetic restored rows."""
import json
import subprocess
import sys
import time
import urllib.request
import uuid


def sql(text):
    return subprocess.check_output([
        "docker", "compose", "exec", "-T", "identity-postgres", "psql", "-XAtq",
        "-v", "ON_ERROR_STOP=1", "-U", "identity_host_runtime", "sankrav_identity"
    ], input=text, text=True, timeout=15).strip()


def read(url):
    with urllib.request.urlopen("http://127.0.0.1:" + url, timeout=5) as response:
        return json.load(response)


def check_edge(path, expected):
    result = subprocess.check_output([
        "curl", "--silent", "--show-error", "--max-time", "10", "--noproxy", "*",
        "--resolve", "accounts.sankrav.test:8443:127.0.0.1", "--cacert", ".local-certs/sankrav-local-ca.pem",
        "--output", "/dev/null", "--write-out", "%{response_code}", "https://accounts.sankrav.test:8443/" + path
    ], text=True, timeout=15)
    if int(result) != expected:
        raise RuntimeError(f"Unexpected status {result} on {path}")


if __name__ == "__main__":
    check_edge(".well-known/openid-configuration", 200)
    for path in ("internal", "Internal/platform/switches", "INTERNAL/test-sink/messages", "internal/diagnostics/allocated-bytes"):
        check_edge(path, 404)
    unauthenticated = subprocess.check_output([
        "curl", "--silent", "--show-error", "--max-time", "10", "--noproxy", "*", "--output", "/dev/null", "--write-out", "%{response_code}",
        "http://127.0.0.1:5100/internal/diagnostics/allocated-bytes"
    ], text=True, timeout=15)
    if unauthenticated != "401":
        raise RuntimeError("Local allocation diagnostics must require service authentication")
    tag = uuid.uuid4().hex
    try:
        sql(f"""
            INSERT INTO identity_delivery_sink_messages
            (id,channel,recipient,subject,body,correlation_id,status,attempt_count,created_at_utc,next_attempt_at_utc)
            SELECT gen_random_uuid(),channel,recipient,'{tag}','{tag}','{tag}','Pending',0,now(),now()
            FROM (VALUES ('Email','blocked@example.invalid'),('Email','malformed'),('Email','allowed@sankrav.test'),
                         ('Sms','+12025550123'),('Sms','+442079460123')) AS sample(channel,recipient)
        """)
        for attempt in range(30):
            rows = sql(f"""
                SELECT count(*) FILTER (WHERE status='Delivered' AND recipient IN ('allowed@sankrav.test','+12025550123')),
                       count(*) FILTER (WHERE status='Pending' AND attempt_count>0)
                FROM identity_delivery_sink_messages WHERE correlation_id='{tag}'
            """)
            if rows == "2|3":
                break
            time.sleep(1)
        else:
            raise RuntimeError("Expected two deliveries and three blocked rows")
        emails = [x for x in read("8125/api/v1/messages")["messages"] if x["Subject"] == tag]
        sms = [x for x in read("8190/messages") if x["body"] == tag]
        if len(emails) != 1 or len(sms) != 1 or sms[0]["recipient"] != "+12025550123":
            raise RuntimeError("Unexpected simulator captures")
    finally:
        # Delete only this run's synthetic rows so the retry loop cannot distort later measurements.
        primary = sys.exc_info()[1]
        try:
            sql(f"DELETE FROM identity_delivery_sink_messages WHERE correlation_id='{tag}'")
        except (OSError, subprocess.SubprocessError) as cleanup:
            if primary is None:
                raise
            print(f"Cleanup failed for synthetic batch {tag} ({type(cleanup).__name__})", file=sys.stderr)
    print("TLS edge, SMTP, SMS simulator, restored-row allowlists and malformed recipients passed")
