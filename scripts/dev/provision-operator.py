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
password = "Demo-" + secrets.token_hex(11) + "!"
totp = base64.b32encode(secrets.token_bytes(20)).decode()
database = secrets.token_hex(28)
tls = secrets.token_hex(24)
salt = secrets.token_bytes(16)
# ASP.NET Core Identity PasswordHasher v3 header, PBKDF2-HMACSHA512.
rounds = 210000
digest = hashlib.pbkdf2_hmac("sha512", password.encode(), salt, rounds, 32)
encoded = base64.b64encode(b"\x01" + struct.pack(">III", 2, rounds, len(salt)) + salt + digest).decode()
grants = [
    "users.read", "users.disable", "users.enable", "users.close", "users.withdraw-contact-verification",
    "audit.read", "settings.read", "settings.manage", "applications.read", "applications.manage",
    "keys.read", "keys.manage", "events.read", "events.manage",
]
options = {
    "ConnectionStrings": {"IdentityDb": "Host=identity-postgres;Database=sankrav_identity;"
                          f"Username=identity_admin_runtime;Password={database};Command Timeout=10"},
    "Kestrel": {"Certificates": {"Default": {"Path": "/run/admin/server.pfx", "Password": tls}}},
    "Operators": [{"Name": "operator", "Version": str(uuid.uuid4()), "PasswordHash": encoded,
                   "Secret": totp, "Grants": grants}],
}
for name, value in [
    ("login.txt", f"operator\n{password}\n{totp}"),
    ("certificate-password", tls),
    ("database-password", database),
    ("runtime.json", json.dumps(options)),
]:
    with (root / name).open("x", encoding="utf-8") as file:
        file.write(value + "\n")
