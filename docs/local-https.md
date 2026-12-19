# Local HTTPS Issuer Setup

Sankrav Identity requires real HTTPS locally (`https://accounts.sankrav.test`) so host-only `Secure` cookies (`__Host-sankrav-id`, `__Host-sankrav-csrf`), OIDC redirects, Android App Links, and Apple Associated Domains behave realistically.

## 1. Generate constrained local CA and server certificate

```sh
bash scripts/dev/setup-local-https.sh
```

Certificates are written to `.local-certs/` (`chmod 700`, gitignored):
- `.local-certs/sankrav-local-ca.pem` (Constrained Local Root CA, **90-day lifetime**, critical `nameConstraints` restricted exclusively to `DNS:.sankrav.test`, `DNS:localhost`, `IP:127.0.0.1/255.255.255.255` — cannot sign certs for any external domain)
- `.local-certs/accounts.sankrav.test.pem` and `-key.pem` (**30-day** leaf cert with SANs `accounts.sankrav.test`, `localhost`, `127.0.0.1`)

> **Security note:** Never share `.local-certs/sankrav-local-ca-key.pem` outside the developer machine. Prefer curl `--cacert` or per-browser dev profiles when system-wide trust is not needed; remove the CA from test devices when finished.

## 2. Map local host name

Add to `/etc/hosts` (macOS/Linux) or `C:\Windows\System32\drivers\etc\hosts` (Windows):

```text
127.0.0.1 accounts.sankrav.test
```

## 3. Trust the constrained local CA (optional for browser/device testing)

- **macOS (Desktop Safari / Chrome / Edge):**
  ```sh
  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain .local-certs/sankrav-local-ca.pem
  ```
- **Linux (Ubuntu/Debian):**
  ```sh
  sudo cp .local-certs/sankrav-local-ca.pem /usr/local/share/ca-certificates/sankrav-local-ca.crt
  sudo update-ca-certificates
  ```
- **Android test device / emulator:** Push `.local-certs/sankrav-local-ca.pem` to device storage, then install via *Settings → Security → Encryption & credentials → Install a certificate → CA certificate*. For Android debug builds targeting `accounts.sankrav.test`, trust `<certificates src="user"/>` in the debug `network_security_config.xml`.
- **iOS / iPadOS test device:** Transfer `.local-certs/sankrav-local-ca.pem` via AirDrop/Mail, install the configuration profile under *Settings → General → VPN & Device Management*, then enable full trust under *Settings → General → About → Certificate Trust Settings*.

## 4. Start stack with HTTPS proxy

```sh
docker compose --profile https up -d --build
curl --cacert .local-certs/sankrav-local-ca.pem https://accounts.sankrav.test:8443/.well-known/openid-configuration
```

Note: Caddy explicitly blocks `/internal/*` with `404` at the HTTPS edge so internal admin and test-sink routes are never exposed through the proxy.
