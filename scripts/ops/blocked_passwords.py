"""Build Host's blocked-password list from a public list of common passwords.

  python3 scripts/ops/blocked_passwords.py path/to/100k-most-used-passwords-NCSC.txt

Download the list from https://github.com/danielmiessler/SecLists at the commit named in blocked-passwords.NOTICE.txt.
To move to a newer list, update SOURCE_SHA256 here and the commit in that notice.
"""
import argparse
import hashlib
from pathlib import Path
import sys

SOURCE_SHA256 = 'c2e5696882c603b76bb67a47ee970897e5a76fc4c3f5547abe3d0ca340c576e0'
TARGET = Path(__file__).resolve().parents[2] / 'src/backend/sankrav-identity/Sankrav.Identity.Host/blocked-passwords.sha256'
# Identity refuses shorter passwords anyway (AccountOptions.MinimumLength).
MINIMUM_LENGTH = 8


def digests(source):
    """Return one sorted, uppercase SHA-256 digest per usable password."""
    passwords = {line for line in source.decode('utf-8').split('\n') if len(line) >= MINIMUM_LENGTH}
    return sorted(hashlib.sha256(password.encode()).hexdigest().upper() for password in passwords)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('source', type=Path)
    source = parser.parse_args().source.read_bytes()
    if hashlib.sha256(source).hexdigest() != SOURCE_SHA256:
        sys.exit('This is not the reviewed version of the list. Nothing was written.')
    lines = digests(source)
    TARGET.write_text('\n'.join(lines) + '\n', encoding='ascii')
    print(f'Wrote {len(lines)} digests to {TARGET.name}')


if __name__ == '__main__':
    main()
