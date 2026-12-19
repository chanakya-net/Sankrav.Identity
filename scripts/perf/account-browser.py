"""Run with uv run --with playwright python scripts/perf/account-browser.py on the isolated HTTPS Compose stack."""
import json
import os
import re
import secrets
import time
import urllib.request
from playwright.sync_api import sync_playwright

BASE = "https://accounts.sankrav.test:8443"
EMAIL = f"journey-{secrets.token_hex(5)}@sankrav.test"
PASSWORD = secrets.token_urlsafe(24)
PHONE = f"+120255501{secrets.randbelow(100):02}"


def read(url):
    with urllib.request.urlopen(url, timeout=4) as response:
        return json.load(response)


def message(sms=False):
    for _ in range(50):
        if sms:
            for item in reversed(read("http://127.0.0.1:8190/messages")):
                if item["recipient"] == PHONE:
                    return item["body"]
        else:
            for item in read("http://127.0.0.1:8125/api/v1/messages")["messages"]:
                if item["To"][0]["Address"] == EMAIL:
                    return read("http://127.0.0.1:8125/api/v1/message/" + item["ID"])["Text"]
        time.sleep(0.2)
    raise RuntimeError("Simulator delivery timed out")


def create(page, phone=False):
    response = page.goto(BASE + "/Account/Create" + ("?method=phone" if phone else ""))
    assert response.status == 200, response.status
    page.fill("[name=name]", "Browser check")
    page.fill("[name=destination]", PHONE if phone else EMAIL)
    if not phone:
        page.fill("[name=password]", PASSWORD)
    page.check("[name=accepted]")
    page.get_by_role("button", name="Send verification code").click()
    page.wait_for_url("**/Account/Verify?**")


def signed_in(context):
    return any(c["name"] == "__Host-sankrav-id" for c in context.cookies())


with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.environ.get("PLAYWRIGHT_CHROMIUM_EXECUTABLE"),
                                 args=["--host-resolver-rules=MAP accounts.sankrav.test 127.0.0.1"])
    first = browser.new_context(ignore_https_errors=True)
    other = browser.new_context(ignore_https_errors=True, viewport={"width": 390, "height": 844})
    page = first.new_page()
    page.set_default_timeout(5000)
    create(page)
    second = other.new_page()
    second.set_default_timeout(5000)
    link = re.search(r"https://accounts\.sankrav\.test:8443/Account/Verify#Enrollment\.[a-f0-9]{32}\.[A-F0-9]{64}", message()).group()
    second.goto(link)
    second.get_by_role("button", name="Confirm").click()
    second.get_by_text("All set").wait_for()
    assert not signed_in(first) and not signed_in(other)
    print("Mailpit cross-browser verification without session passed")
    page.goto(BASE + "/Account/SignIn")
    page.fill("[name=identifier]", EMAIL)
    page.fill("[name=password]", PASSWORD)
    page.get_by_role("button", name="Sign in", exact=True).click()
    page.wait_for_url("**/Account/SignIn?**")
    assert signed_in(first)
    print("Password sign-in passed")
    if os.getenv("CHECK_ROLLBACK_COOKIE") == "1":
        older = "https://accounts.sankrav.test:8444"
        page.goto(older + "/Account/SignIn?complete=true")
        page.get_by_text("You signed in to your Sankrav account.").wait_for()
        first.clear_cookies()
        page.goto(older + "/Account/SignIn")
        page.fill("[name=identifier]", EMAIL)
        page.fill("[name=password]", PASSWORD)
        page.get_by_role("button", name="Sign in", exact=True).click()
        page.wait_for_url("**/Account/SignIn?**")
        assert signed_in(first)
        page.goto(BASE + "/Account/SignIn?complete=true")
        page.get_by_text("You signed in to your Sankrav account.").wait_for()
        print("Bidirectional browser cookie continuity passed")
    create(second, True)
    second.fill("[name=value]", re.search(r"\b\d{6}\b", message(True)).group())
    second.get_by_role("button", name="Confirm").click()
    second.wait_for_url("**/Account/SignIn?**")
    assert signed_in(other)
    print("SMS simulator phone-only enrollment and sign-in passed")
    browser.close()
