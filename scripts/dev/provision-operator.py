"""Create a private, synthetic operator for the local Docker preview only."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import struct
import sys
import uuid

os.umask(0o077)
root = Path(sys.argv[1])
database = secrets.token_hex(28)
authentication = secrets.token_hex(28)
tls = secrets.token_hex(24)


def credentials(name, grants):
    password = "Demo-" + secrets.token_hex(11) + "!"
    totp = base64.b32encode(secrets.token_bytes(20)).decode()
    salt = secrets.token_bytes(16)
    rounds = 210000
    digest = hashlib.pbkdf2_hmac("sha512", password.encode(), salt, rounds, 32)
    encoded = base64.b64encode(b"\x01" + struct.pack(">III", 2, rounds, len(salt)) + salt + digest).decode()
    return ({"Name": name, "Version": str(uuid.uuid4()), "PasswordHash": encoded,
             "Secret": totp, "Grants": grants}, f"{name}\n{password}\n{totp}")


grants = [
    "users.read", "users.disable", "users.enable", "users.close", "users.withdraw-contact-verification",
    "audit.read", "settings.read", "settings.manage", "applications.read", "applications.manage",
    "keys.read", "keys.manage", "events.read", "events.manage",
    "operators.read", "operators.invite", "operators.manage", "operators.recover",
    "roles.read", "roles.propose", "roles.approve", "sessions.read", "sessions.revoke", "audit.export",
    "applications.validate", "applications.approve", "applications.publish", "applications.emergency", "policies.read", "policies.propose", "policies.approve",
    "cases.read", "cases.claim", "cases.propose", "cases.decide", "cases.activate", "cases.evidence",

]
if (root / "runtime.json").exists():
    previous = json.loads((root / "runtime.json").read_text())
    first = previous.pop("Operators")[0]
    previous["ConnectionStrings"]["OperatorAuthenticationDb"] = (
        "Host=identity-postgres;Database=sankrav_identity;"
        f"Username=identity_operator_auth;Password={authentication};Command Timeout=10"
    )
    with (root / "authentication-password").open("x") as file:
        file.write(authentication + "\n")
    first["Grants"] = grants
    second, login = credentials("reviewer", grants)
    with (root / "reviewer-login.txt").open("x") as file:
        file.write(login + "\n")
    with (root / "bootstrap.json").open("x") as file:
        json.dump({"Environment": "Local", "DatabaseName": "sankrav_identity", "Operators": [first, second]}, file)
    # Replace the old credential-bearing runtime configuration atomically.
    updated = root / "runtime.new.json"
    updated.write_text(json.dumps(previous) + "\n")
    updated.replace(root / "runtime.json")
    sys.exit(0)

first, first_login = credentials("operator", grants)
second, second_login = credentials("reviewer", grants)
options = {
    "ConnectionStrings": {"IdentityDb": "Host=identity-postgres;Database=sankrav_identity;"
                          f"Username=identity_admin_runtime;Password={database};Command Timeout=10",
                          "OperatorAuthenticationDb": "Host=identity-postgres;Database=sankrav_identity;"
                          f"Username=identity_operator_auth;Password={authentication};Command Timeout=10"},
    "Kestrel": {"Certificates": {"Default": {"Path": "/run/admin/server.pfx", "Password": tls}}},
}
for name, value in [
    ("login.txt", first_login),
    ("reviewer-login.txt", second_login),
    ("bootstrap.json", json.dumps({"Environment": "Local", "DatabaseName": "sankrav_identity", "Operators": [first, second]})),
    ("certificate-password", tls),
    ("database-password", database),
    ("authentication-password", authentication),
    ("runtime.json", json.dumps(options)),
]:
    with (root / name).open("x", encoding="utf-8") as file:
        file.write(value + "\n")
