#!/usr/bin/env python3
"""Synthetic OIDC sign-in probe using the registered stub-web confidential client (Stage 4 Task 24)."""

import argparse
import base64
import hashlib
import http.client
import http.cookiejar
import json
import os
import re
import secrets
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_pkce():
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    return verifier, challenge


def build_opener(ca_file, connect_to=None):
    ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
    jar = http.cookiejar.CookieJar()
    if connect_to:
        class ResolvedHTTPSConnection(http.client.HTTPSConnection):
            def connect(self):
                sock = socket.create_connection((connect_to, self.port), self.timeout, self.source_address)
                self.sock = ctx.wrap_socket(sock, server_hostname=self.host)

        class ResolvedHTTPSHandler(urllib.request.HTTPSHandler):
            def https_open(self, req):
                return self.do_open(ResolvedHTTPSConnection, req)

        https_handler = ResolvedHTTPSHandler(context=ctx)
    else:
        https_handler = urllib.request.HTTPSHandler(context=ctx)

    return urllib.request.build_opener(
        https_handler,
        urllib.request.HTTPCookieProcessor(jar),
        NoRedirect(),
    )


def fetch(opener, method, url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        resp = opener.open(req, timeout=15)
        return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers.items()), err.read().decode("utf-8", errors="replace")


def decode_jwt_payload(jwt_str):
    parts = jwt_str.split(".")
    if len(parts) != 3:
        raise RuntimeError("Malformed JWT returned from token endpoint.")
    pad = "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(parts[1] + pad).decode("utf-8"))


def run_probe(args):
    opener = build_opener(args.ca_cert, args.connect_to)
    base = args.base_url.rstrip("/")
    redirect_uri = args.redirect_uri

    # 1. Verify discovery & JWKS
    status, _, disc_body = fetch(opener, "GET", f"{base}/.well-known/openid-configuration")
    if status != 200:
        raise RuntimeError(f"Discovery failed: HTTP {status}")
    disc = json.loads(disc_body)
    status, _, jwks_body = fetch(opener, "GET", f"{base}/.well-known/jwks")
    if status != 200 or not json.loads(jwks_body).get("keys"):
        raise RuntimeError(f"JWKS failed: HTTP {status}")

    # 2. Start authorization code + PKCE S256 flow
    verifier, challenge = make_pkce()
    state = secrets.token_urlsafe(16)
    nonce = secrets.token_urlsafe(16)
    params = urllib.parse.urlencode(
        {
            "response_type": "code",
            "client_id": args.client_id,
            "redirect_uri": redirect_uri,
            "scope": "openid profile email",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    auth_url = f"{base}/connect/authorize?{params}"
    status, headers, _ = fetch(opener, "GET", auth_url)
    if status != 302 or not headers.get("Location", "").startswith("/Account/SignIn"):
        raise RuntimeError(f"Expected SignIn redirect, got HTTP {status} Location={headers.get('Location')}")

    sign_in_loc = headers["Location"]
    status, _, html = fetch(opener, "GET", f"{base}{sign_in_loc}")
    if status != 200:
        raise RuntimeError(f"GET SignIn page failed: HTTP {status}")
    match = re.search(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"', html)
    if not match:
        raise RuntimeError("Antiforgery token missing from SignIn page.")
    parsed_qs = urllib.parse.parse_qs(urllib.parse.urlsplit(sign_in_loc).query)
    form = urllib.parse.urlencode(
        {
            "__RequestVerificationToken": match.group(1),
            "returnUrl": parsed_qs.get("returnUrl", [""])[0],
            "identifier": args.identifier,
            "password": args.password,
        }
    ).encode("utf-8")
    status, headers, _ = fetch(
        opener,
        "POST",
        f"{base}{sign_in_loc}",
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if status != 302 or not headers.get("Location", "").startswith("/connect/authorize"):
        raise RuntimeError(f"Expected authorize resume redirect, got HTTP {status}")

    status, headers, _ = fetch(opener, "GET", f"{base}{headers['Location']}")
    if status != 302 or not headers.get("Location", "").startswith(redirect_uri):
        raise RuntimeError(f"Expected callback redirect, got HTTP {status}")
    cb_qs = urllib.parse.parse_qs(urllib.parse.urlsplit(headers["Location"]).query)
    if cb_qs.get("state", [None])[0] != state:
        raise RuntimeError("State mismatch on callback.")
    code = cb_qs["code"][0]

    # 3. Redeem code at token endpoint (without browser cookie)
    token_opener = build_opener(args.ca_cert, args.connect_to)
    t0 = time.perf_counter()
    token_body = urllib.parse.urlencode(
        {
            "grant_type": "authorization_code",
            "client_id": args.client_id,
            "client_secret": args.client_secret,
            "redirect_uri": redirect_uri,
            "code": code,
            "code_verifier": verifier,
        }
    ).encode("utf-8")
    status, _, resp_text = fetch(
        token_opener,
        "POST",
        f"{base}/connect/token",
        data=token_body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if status != 200:
        raise RuntimeError(f"Token redemption failed: HTTP {status} body={resp_text}")
    tokens = json.loads(resp_text)
    claims = decode_jwt_payload(tokens["id_token"])
    if claims.get("iss") != disc["issuer"] or claims.get("aud") != args.client_id or claims.get("nonce") != nonce:
        raise RuntimeError("ID token issuer, audience, or nonce mismatch.")
    for required in ("sub", "sid", "auth_time", "amr", "security_revision"):
        if required not in claims:
            raise RuntimeError(f"Missing required claim: {required}")

    print(
        json.dumps(
            {
                "status": "ok",
                "issuer": claims["iss"],
                "clientId": args.client_id,
                "redemptionMs": round(elapsed_ms, 2),
                "securityRevision": claims["security_revision"],
            }
        )
    )


def main():
    parser = argparse.ArgumentParser(description="Run synthetic OIDC stub-web sign-in probe.")
    parser.add_argument("--base-url", default="https://accounts.sankrav.test:8443")
    parser.add_argument("--connect-to", default="")
    parser.add_argument("--ca-cert", default=".local-certs/sankrav-local-ca.pem")
    parser.add_argument("--client-id", default="stub-web")
    parser.add_argument("--client-secret", default=os.environ.get("OIDC_STUB_WEB_SECRET", ""))
    parser.add_argument("--redirect-uri", default="https://stub.sankrav.test/signin-callback")
    parser.add_argument("--identifier", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--repeat", type=int, default=1)
    args = parser.parse_args()
    if not args.client_secret:
        print("Error: --client-secret or OIDC_STUB_WEB_SECRET is required.", file=sys.stderr)
        return 2
    for _ in range(max(1, args.repeat)):
        run_probe(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
