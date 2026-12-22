"""One-off local trust and independent platform credentials. No product entries."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys

os.umask(0o077)
root = Path(sys.argv[1])
lab = root.name == 'guided-lab'
rehearsal = root.name == 'product-rehearsal'
host = "accounts-lab.sankrav.test" if lab else "accounts.sankrav.test"
tls, admin, binding, mail = (18443, 18543, 18643, 18125) if lab else (8443, 8543, 8643, 8125)
prefix = "172.29" if lab else "172.28"
if rehearsal:
    # Products expect the usual issuer address. Only the ports on this computer differ.
    admin, binding, mail, prefix = 28543, 28643, 28125, "10.213"
count = 2 if lab else 1
issuer = f"https://{host}:{tls}"
(root / "admin").mkdir(exist_ok=True)
if not (root / "admin/bootstrap.json").exists():
    subprocess.run([sys.executable, "scripts/dev/provision-operator.py", str(root / "admin")], check=True)


def run(*args):
    return subprocess.run(["openssl", *args], cwd=root, capture_output=True, check=True).stdout.decode().strip()


def write(name, content):
    with (root / name).open('x') as out:
        out.write(content + "\n")


if not (root / "ca.pem").exists():
    run("req", "-x509", "-newkey", "rsa:3072", "-nodes", "-keyout", "ca-key.pem", "-out", "ca.pem",
        "-days", "90", "-subj", "/CN=Identity publishing local CA", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "nameConstraints=critical,permitted;DNS:sankrav.test,permitted;DNS:localhost,permitted;IP:127.0.0.1/255.255.255.255")
    write("tls.ext", f"subjectAltName=DNS:{host},DNS:localhost,DNS:identity-publisher.sankrav.test,IP:127.0.0.1\n"
          "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth")
    run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "tls-key.pem", "-out", "tls.csr", "-subj", f"/CN={host}")
    run("x509", "-req", "-in", "tls.csr", "-CA", "ca.pem", "-CAkey", "ca-key.pem", "-CAcreateserial",
        "-days", "89", "-extfile", "tls.ext", "-out", "tls.pem")
    (root / "ca.pem").chmod(0o444)
    for name in ("directory", "rehearsal"):
        run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.pem",
            "-days", "89", "-subj", f"/CN=platform-{name}", "-addext", "extendedKeyUsage=clientAuth")
    write("publisher-password", secrets.token_hex(32))
    write("tls-password", secrets.token_hex(32))
    for name, pwd in [("publisher.pfx", "tls-password"), ("admin/server.pfx", "admin/certificate-password")]:
        run("pkcs12", "-export", "-in", "tls.pem", "-inkey", "tls-key.pem", "-passout", "file:" + pwd, "-out", name)
        (root / name).chmod(0o444)
    (root / "admin/runtime.json").chmod(0o444)


caddyfile = Path("infra/caddy/Caddyfile").read_text().replace("accounts.sankrav.test:8443", f"{host}:{tls}")
if not (root / "Caddyfile").exists() or (root / "Caddyfile").read_text() != caddyfile:
    (root / "Caddyfile").write_text(caddyfile)


def fingerprint(name):
    return run("x509", "-in", f"{name}.pem", "-fingerprint", "-noout", "-sha256").split("=")[1].replace(':', '')


if not (root / "publisher.json").exists():
    config = {
        "Kestrel": {"Certificates": {"Default": {"Path": "/run/publisher.pfx", "Password": (root / "tls-password").read_text().strip()}}},
        "ConnectionStrings": {"Publisher": "Host=identity-postgres;Database=sankrav_identity;Username=identity_publisher;"
                               "Password=" + (root / "publisher-password").read_text().strip()},
        "Publishing": {"Enabled": True, "Zone": "sankrav.test", "Environment": "local",
                       "HostCount": count, "WorkerCount": count,
                       "DirectoryCertificate": fingerprint("directory"), "RehearsalCertificate": fingerprint("rehearsal"),
                       "RehearsalIssuer": "https://rehearsal.sankrav.test",
                       "PublicNetwork": prefix + ".81.0/24", "ReceiverNetwork": prefix + ".82.0/24"}
    }
    write("publisher.json", json.dumps(config))
    (root / "publisher.json").chmod(0o444)
if not (root / "compose.env").exists():
    env = dict(DIR=str(root), HOST=host, TLS=tls, ADMIN=admin, MAIL=mail, BINDING=binding, COUNT=count, ISSUER=issuer,
               EDGE=prefix+".80", PUBLIC=prefix+".81", PRIVATE=prefix+".82")
    lines = [f"GUIDED_{key}={value}" for key, value in env.items()]
    lines += [f"IDENTITY_{role}_PASSWORD={secrets.token_hex(32)}" for role in ["PG_ADMIN", "DEPLOYER", "HOST", "WORKER", "OPS"]]
    write("compose.env", "\n".join(lines))
