"""Run with uv run --with playwright python scripts/perf/oidc-browser.py on the isolated HTTPS Compose stack."""
import base64
import hashlib
import json
import os
import re
import secrets
import subprocess
import time
import urllib.parse
import urllib.request
from playwright.sync_api import sync_playwright

BASE = "https://accounts.sankrav.test:8443"
REDIRECT_URI = "https://stub.sankrav.test/signin-callback"
EMAIL = f"oidc-browser-{secrets.token_hex(5)}@sankrav.test"
PASSWORD = secrets.token_urlsafe(24)


def read_json(url):
    with urllib.request.urlopen(url, timeout=5) as response:
        return json.load(response)


def wait_for_email_link():
    for _ in range(50):
        for item in read_json("http://127.0.0.1:8125/api/v1/messages")["messages"]:
            if item["To"][0]["Address"] == EMAIL:
                text = read_json("http://127.0.0.1:8125/api/v1/message/" + item["ID"])["Text"]
                match = re.search(
                    r"https://accounts\.sankrav\.test:8443/Account/Verify#Enrollment\.[a-f0-9]{32}\.[A-F0-9]{64}",
                    text,
                )
                if match:
                    return match.group()
        time.sleep(0.2)
    raise RuntimeError("Mailpit enrollment email timed out")


def load_stub_secret():
    raw = subprocess.check_output(
        ["docker", "compose", "exec", "-T", "identity-host", "cat", "/host-secrets/host-secrets.json"],
        text=True,
    )
    return json.loads(raw)["identity--code-redemption--stub-web"]


def main():
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    state = secrets.token_urlsafe(16)
    nonce = secrets.token_urlsafe(16)

    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            executable_path=os.environ.get("PLAYWRIGHT_CHROMIUM_EXECUTABLE"),
            args=["--host-resolver-rules=MAP accounts.sankrav.test 127.0.0.1, MAP stub.sankrav.test 127.0.0.1"],
        )
        context = browser.new_context(ignore_https_errors=True)
        page = context.new_page()
        page.set_default_timeout(10000)

        csp_errors = []
        page.on(
            "console",
            lambda msg: csp_errors.append(msg.text) if "form-action" in msg.text else None,
        )

        # 1. Create and verify a synthetic account via Stage 3 Razor Pages
        resp = page.goto(BASE + "/Account/Create")
        assert resp.status == 200, resp.status
        page.fill("[name=name]", "Chromium OIDC User")
        page.fill("[name=destination]", EMAIL)
        page.fill("[name=password]", PASSWORD)
        page.check("[name=accepted]")
        page.get_by_role("button", name="Send verification code").click()
        page.wait_for_url("**/Account/Verify?**")

        link = wait_for_email_link()
        page.goto(link)
        page.get_by_role("button", name="Confirm").click()
        page.get_by_text("All set").wait_for()

        # 2. Intercept the product callback origin so Chromium navigates all the way there (subject to real CSP form-action!)
        captured = {}

        def handle_callback(route):
            captured["url"] = route.request.url
            route.fulfill(status=200, content_type="text/html", body="<h1>Stub Callback Reached</h1>")

        page.route("https://stub.sankrav.test/signin-callback*", handle_callback)

        # 3. Start OIDC /connect/authorize -> redirects to /Account/SignIn
        auth_qs = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": "stub-web",
            "redirect_uri": REDIRECT_URI,
            "scope": "openid profile email",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        })
        sign_in_resp = page.goto(f"{BASE}/connect/authorize?{auth_qs}")
        assert "/Account/SignIn" in page.url, f"Expected /Account/SignIn, got {page.url}"
        csp = sign_in_resp.headers.get("content-security-policy", "")
        assert "form-action 'self' https://stub.sankrav.test" in csp, f"Missing callback origin in CSP: {csp}"
        assert page.locator("[data-product-name='Sankrav Stub Web']").count() == 1

        # 4. Submit SignIn form in real Chromium -> POST -> /connect/authorize -> https://stub.sankrav.test/signin-callback
        page.fill("[name=identifier]", EMAIL)
        page.fill("[name=password]", PASSWORD)
        page.get_by_role("button", name="Sign in", exact=True).click()
        page.wait_for_url("https://stub.sankrav.test/signin-callback*")
        page.get_by_text("Stub Callback Reached").wait_for()

        assert not csp_errors, f"Unexpected CSP violations in Chromium: {csp_errors}"
        assert "url" in captured, "Chromium never reached the product callback URL"
        cb_qs = urllib.parse.parse_qs(urllib.parse.urlsplit(captured["url"]).query)
        assert cb_qs.get("state", [None])[0] == state, "State mismatch on callback"
        code = cb_qs["code"][0]

        # 5. Redeem authorization code from back-channel (outside browser)
        secret = load_stub_secret()
        token_body = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "client_id": "stub-web",
            "client_secret": secret,
            "redirect_uri": REDIRECT_URI,
            "code": code,
            "code_verifier": verifier,
        })
        redeem_out = subprocess.check_output(
            [
                "curl", "--silent", "--show-error", "--fail", "--noproxy", "*",
                "--resolve", "accounts.sankrav.test:8443:127.0.0.1",
                "--cacert", ".local-certs/sankrav-local-ca.pem",
                "-H", "Content-Type: application/x-www-form-urlencoded",
                "--data", token_body,
                f"{BASE}/connect/token",
            ],
            text=True,
        )
        tokens = json.loads(redeem_out)
        assert "id_token" in tokens, f"Missing id_token: {tokens}"
        payload_b64 = tokens["id_token"].split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload_b64 + "=" * (-len(payload_b64) % 4)))
        assert claims["aud"] == "stub-web" and claims["nonce"] == nonce and claims["email"] == EMAIL

        # 6. Verify untrusted redirect_uri in SignIn returnUrl NEVER loosens form-action 'self'
        evil_qs = urllib.parse.urlencode({
            "returnUrl": "/connect/authorize?client_id=stub-web&redirect_uri=https://evil.example/cb"
        })
        evil_resp = page.goto(f"{BASE}/Account/SignIn?{evil_qs}")
        evil_csp = evil_resp.headers.get("content-security-policy", "")
        assert "evil.example" not in evil_csp and "form-action 'self';" in evil_csp, f"Unexpected CSP: {evil_csp}"

        browser.close()
        print("Chromium real-browser OIDC POST -> /connect/authorize -> callback -> token redemption PASSED (0 CSP errors)")


if __name__ == "__main__":
    main()
