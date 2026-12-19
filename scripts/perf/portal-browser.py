"""Run with uv run --with playwright python scripts/perf/portal-browser.py on the isolated HTTPS Compose stack."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import time
import urllib.parse
import urllib.request
from playwright.sync_api import sync_playwright

BASE = "https://accounts.sankrav.test:8443"
LOCALES = ["en-IN", "hi-IN", "ta-IN", "te-IN", "bn-IN", "ml-IN", "kn-IN", "mr-IN", "gu-IN"]
EMAIL_A = f"portal-a-{secrets.token_hex(5)}@sankrav.test"
EMAIL_B = f"portal-b-{secrets.token_hex(5)}@sankrav.test"
PASSWORD = secrets.token_urlsafe(24)


def read_json(url):
    with urllib.request.urlopen(url, timeout=5) as response:
        return json.load(response)


def wait_for_email_link(email):
    for _ in range(60):
        for item in read_json("http://127.0.0.1:8125/api/v1/messages")["messages"]:
            if item["To"][0]["Address"] == email:
                text = read_json("http://127.0.0.1:8125/api/v1/message/" + item["ID"])["Text"]
                match = re.search(
                    r"https://accounts\.sankrav\.test:8443/Account/Verify#Enrollment\.[a-f0-9]{32}\.[A-F0-9]{64}",
                    text,
                )
                if match:
                    return match.group()
        time.sleep(0.2)
    raise RuntimeError(f"Mailpit enrollment email timed out for {email}")


def totp_now(base32_key):
    clean = re.sub(r"[^A-Z2-7]", "", base32_key.upper())
    pad = "=" * ((8 - len(clean) % 8) % 8)
    key = base64.b32decode(clean + pad)
    step = int(time.time()) // 30
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def check_a11y_and_metrics(page, screen_name, expected_lang="en-IN"):
    metrics = page.evaluate("""() => {
        const html = document.documentElement;
        const h1s = document.querySelectorAll('h1');
        const main = document.querySelector('main#main-content');
        const skip = document.querySelector('a.skip-link');
        const header = document.querySelector('header');
        const inputs = [...document.querySelectorAll('input:not([type=hidden]):not([disabled]), select:not([disabled])')];
        const unlabeled = inputs.filter(el => {
            if (el.getAttribute('aria-label')) return false;
            if (el.id && document.querySelector(`label[for="${el.id}"]`)) return false;
            return !el.closest('label');
        }).map(el => el.name || el.id || el.tagName);
        const svgs = [...document.querySelectorAll('svg')];
        const badSvgs = svgs.filter(s => !s.getAttribute('aria-label') && s.getAttribute('aria-hidden') !== 'true').length;
        const overflow = document.documentElement.scrollWidth > window.innerWidth + 2;
        const resources = performance.getEntriesByType('resource').map(r => ({
            name: r.name,
            transferSize: r.transferSize || 0,
            encodedBodySize: r.encodedBodySize || 0,
        }));
        const jsHeap = performance.memory ? performance.memory.usedJSHeapSize : 0;
        return {
            lang: html.lang,
            dir: html.dir,
            h1Count: h1s.length,
            hasMain: !!main,
            hasSkip: !!skip,
            hasHeader: !!header,
            unlabeled,
            badSvgs,
            overflow,
            docBytes: document.documentElement.outerHTML.length,
            resourceBytes: resources.reduce((a, r) => a + r.encodedBodySize, 0),
            jsHeapBytes: jsHeap,
        };
    }""")
    assert metrics["lang"] == expected_lang, f"{screen_name}: expected lang {expected_lang}, got {metrics['lang']}"
    assert metrics["h1Count"] == 1, f"{screen_name}: expected 1 h1, got {metrics['h1Count']}"
    assert metrics["hasMain"] and metrics["hasSkip"] and metrics["hasHeader"], f"{screen_name}: missing landmark"
    assert not metrics["unlabeled"], f"{screen_name}: unlabeled inputs {metrics['unlabeled']}"
    assert metrics["badSvgs"] == 0, f"{screen_name}: SVG missing accessible label"
    assert not metrics["overflow"], f"{screen_name}: horizontal overflow on viewport"
    return metrics


def create_and_verify(page, email, name):
    page.goto(BASE + "/Account/Create")
    page.fill("[name=name]", name)
    page.fill("[name=destination]", email)
    page.fill("[name=password]", PASSWORD)
    page.check("[name=accepted]")
    page.get_by_role("button", name="Send verification code").click()
    page.wait_for_url("**/Account/Verify?**")
    link = wait_for_email_link(email)
    page.goto(link)
    time.sleep(1.5)
    assert "Only confirm if you created this account" in page.locator("#instruction").inner_text()
    page.get_by_role("button", name="Confirm").click()
    page.get_by_text("All set").wait_for()


def main():
    screen_report = {}
    latencies_ms = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            executable_path=os.environ.get("PLAYWRIGHT_CHROMIUM_EXECUTABLE"),
            args=["--host-resolver-rules=MAP accounts.sankrav.test 127.0.0.1, MAP stub.sankrav.test 127.0.0.1, MAP retail.sankrav.test 127.0.0.1, MAP garage.sankrav.test 127.0.0.1"],
        )
        # Low-end mobile viewport profile (375x812, Moto G / entry Android class)
        context = browser.new_context(ignore_https_errors=True, viewport={"width": 375, "height": 812})
        page = context.new_page()
        page.set_default_timeout(12000)

        # 1. Create two accounts (Person A with very long name to verify wrapping, Person B for shared-device test)
        long_name = "Thiruvengadam Venkatanarasimharajuvaripeta Subramania Chandrasekaran"
        create_and_verify(page, EMAIL_A, long_name)
        create_and_verify(page, EMAIL_B, "Shared Device Person B")

        # 2. Sign-in page checks: autofill attributes, paste support, error summary focus, WCAG landmarks
        t0 = time.perf_counter()
        resp = page.goto(BASE + "/Account/SignIn")
        latencies_ms.append((time.perf_counter() - t0) * 1000)
        assert "no-store" in resp.headers.get("cache-control", "").lower()
        assert resp.headers.get("referrer-policy") == "no-referrer"
        assert page.locator("input[name=identifier][autocomplete=username]").count() == 1
        assert page.locator("input[name=password][autocomplete=current-password]").count() == 1
        screen_report["SignIn"] = check_a11y_and_metrics(page, "SignIn")

        # Trigger validation error -> error summary gets focus
        page.fill("[name=identifier]", EMAIL_A)
        page.fill("[name=password]", "wrong-password-attempt")
        page.get_by_role("button", name="Sign in", exact=True).click()
        page.locator("#error-summary[role=alert]").wait_for()
        focused_id = page.evaluate("() => document.activeElement && document.activeElement.id")
        assert focused_id == "error-summary", f"Expected error-summary focus, got {focused_id}"

        # Sign in cleanly
        page.fill("[name=identifier]", EMAIL_A)
        page.fill("[name=password]", PASSWORD)
        page.get_by_role("button", name="Sign in", exact=True).click()
        page.wait_for_url("**/Account/SignIn?complete=True**")

        # 3. Authenticated portal screens + mobile wrapping + metrics
        for name, path in [
            ("AccountHome", "/Account"),
            ("PersonalDetails", "/Account/PersonalDetails"),
            ("Security", "/Account/Security"),
            ("Devices", "/Account/Devices"),
            ("Review", "/Account/Review"),
        ]:
            t0 = time.perf_counter()
            r = page.goto(BASE + path)
            latencies_ms.append((time.perf_counter() - t0) * 1000)
            assert r.status == 200, f"{name} returned {r.status}"
            assert "no-store" in r.headers.get("cache-control", "").lower()
            screen_report[name] = check_a11y_and_metrics(page, name)

        # 4. MFA Enrollment + inline SVG QR + one-time recovery codes
        page.goto(BASE + "/Account/Security")
        page.locator("#mfa-begin-button").click()
        page.locator("svg[role=img]").wait_for()
        screen_report["MfaEnroll"] = check_a11y_and_metrics(page, "MfaEnroll")
        setup_key = page.locator("[data-mfa-key='true']").inner_text()
        page.fill("#mfa-first-code", totp_now(setup_key))
        page.get_by_role("button", name="Confirm and enable authenticator").click()
        page.locator("[data-recovery-codes='shown-once']").wait_for()
        assert page.locator(".code-grid li").count() == 10

        # 5. All 9 locales render cleanly with zero overflow & exact <html lang>
        for loc in LOCALES:
            t0 = time.perf_counter()
            r = page.goto(f"{BASE}/Account/PersonalDetails?lang={loc}")
            latencies_ms.append((time.perf_counter() - t0) * 1000)
            assert r.status == 200
            check_a11y_and_metrics(page, f"PersonalDetails-{loc}", expected_lang=loc)

        # 6. Shared-device two-person browser test (Person A already signed in -> shared_device=true hides Person A!)
        verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
        captured = {}
        page.route("https://garage.sankrav.test/api/identity/callback*", lambda route: (
            captured.setdefault("url", route.request.url),
            route.fulfill(status=200, content_type="text/html", body="<h1>Garage Callback</h1>"),
        ))
        qs = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": "garage-web-local",
            "redirect_uri": "https://garage.sankrav.test/api/identity/callback",
            "scope": "openid profile",
            "state": "sh-state-1",
            "nonce": "sh-nonce-1",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "shared_device": "true",
            "ui_locales": "en-IN",
        })
        page.goto(f"{BASE}/connect/authorize?{qs}")
        assert "/Account/SignIn" in page.url
        body_text = page.inner_text("body")
        assert EMAIL_A not in body_text and "Thiruvengadam" not in body_text
        page.fill("[name=identifier]", EMAIL_B)
        page.fill("[name=password]", PASSWORD)
        page.get_by_role("button", name="Sign in", exact=True).click()
        page.wait_for_url("https://garage.sankrav.test/api/identity/callback*")
        assert "code=" in captured.get("url", "")

        # 7. Safe browser back check: navigating back does not resurrect cached credentials
        page.go_back()
        assert "no-store" in page.goto(BASE + "/Account/SignIn").headers.get("cache-control", "").lower()

        browser.close()

    latencies_ms.sort()
    p50 = latencies_ms[len(latencies_ms) // 2]
    p95 = latencies_ms[int(len(latencies_ms) * 0.95)]
    print(json.dumps({"screens": screen_report, "pageMixP50Ms": round(p50, 2), "pageMixP95Ms": round(p95, 2)}, indent=2))
    print("Stage 5 Playwright portal, MFA, 9-locale, mobile, WCAG a11y, and shared-device verification PASSED")


if __name__ == "__main__":
    main()
