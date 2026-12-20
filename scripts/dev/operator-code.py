"""Display the current sign-in code for the synthetic Docker preview only."""
import base64
import hashlib
import hmac
from pathlib import Path
import struct
import sys
import time


def main():
    filename = "reviewer-login.txt" if sys.argv[1:] == ["--reviewer"] else "login.txt"
    login = Path(__file__).resolve().parents[2] / ".local-certs/preview/admin" / filename
    if not login.is_file():
        raise SystemExit("Run scripts/dev/start-operator-admin.sh to provision the local preview.")
    secret = base64.b32decode(login.read_text(encoding="utf-8").splitlines()[2])
    now = int(time.time())
    digest = hmac.digest(secret, struct.pack(">Q", now // 30), hashlib.sha1)
    offset = digest[-1] & 15
    value = int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFF_FFFF
    print(f"{value % 1_000_000:06d}   Local preview only. Next code in {30 - now % 30}s.")


if __name__ == "__main__":
    main()
