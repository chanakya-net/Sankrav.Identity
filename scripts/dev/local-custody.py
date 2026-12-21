"""Set up independently scoped local DB credentials and one synthetic case custodian. Private local stack only."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import struct
import sys
import tempfile
import uuid


def write_atomic(path, contents, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as output:
        output.write(contents)
        os.fchmod(output.fileno(), mode)
    os.replace(output.name, path)


def configure(root):
    runtime = root / 'runtime.json'
    config = json.loads(runtime.read_text())
    connections = config['ConnectionStrings']
    changed = False
    for role, key in [('identity_case_custody', 'CaseCustodyDb'), ('identity_enrollment', 'OperatorEnrollmentDb')]:
        path = root / role
        if not path.exists():
            if key in connections:
                raise SystemExit('Missing local role credential. Restore the private installation first.')
            write_atomic(path, secrets.token_hex(32))
        password = path.read_text().strip()
        if len(password) != 64 or not all(c in '0123456789abcdef' for c in password):
            raise SystemExit('Invalid local role credential.')
        expected = f'Host=identity-postgres;Database=sankrav_identity;Username={role};Password={password};Command Timeout=10'
        if key not in connections:
            connections[key] = expected
            changed = True
        elif connections[key] != expected:
            raise SystemExit('Local role configuration mismatch.')
    if changed:
        write_atomic(runtime, json.dumps(config) + '\n', 0o444)
    login = root / 'custodian-login.txt'
    if not login.exists():
        password = 'Demo-' + secrets.token_hex(12) + '!'
        secret = base64.b32encode(secrets.token_bytes(20)).decode('ascii')
        write_atomic(login, f'custodian\n{password}\n{secret}\n')


def bootstrap(root):
    name, password, secret = (root / 'custodian-login.txt').read_text().splitlines()
    if name != 'custodian' or len(base64.b32decode(secret)) != 20 or len(password) < 24:
        raise SystemExit('Invalid local custody material')
    salt = secrets.token_bytes(16)
    rounds = 210000
    digest = hashlib.pbkdf2_hmac('sha512', password.encode(), salt, rounds, 32)
    encoded = base64.b64encode(b'\x01' + struct.pack('>III', 2, rounds, len(salt)) + salt + digest).decode()
    # An existing name, grants, credentials or suspended status must never be overwritten.
    print(f"""BEGIN;
    SELECT pg_advisory_xact_lock(hashtextextended('identity.operator.governance',0));
    SELECT pg_advisory_xact_lock(7412631085432);
    WITH inserted AS (
        INSERT INTO admin.operator_account(id,name,version,state,grants,product_scopes)
        SELECT '{uuid.uuid4()}', 'custodian', gen_random_uuid(), 'active', ARRAY['cases.read','cases.attest'], ARRAY['*']
        WHERE current_database()='sankrav_identity' AND current_user='identity_deployer'
          AND EXISTS (SELECT FROM admin.operator_account WHERE name='operator' AND protected)
          AND NOT EXISTS (SELECT FROM admin.audit WHERE action='operator.custodian-bootstrap')
        ON CONFLICT DO NOTHING RETURNING id
    ), enrolled AS (
        INSERT INTO admin.operator_factor(operator_id,password_hash,totp_secret)
        SELECT id,'{encoded}','{secret}' FROM inserted RETURNING operator_id
    ) INSERT INTO admin.audit(operator_name,action,detail,actor_id,outcome)
        SELECT 'custodian','operator.custodian-bootstrap','Local',operator_id,'recorded' FROM enrolled;
    COMMIT;""")


if __name__ == '__main__':
    os.umask(0o077)
    directory = Path(sys.argv[1])
    if not directory.is_dir() or directory.is_symlink() or directory.stat().st_uid != os.getuid():
        raise SystemExit('Select a private local Admin deployment')
    if sys.argv[2:] == ['configure']:
        configure(directory)
    elif sys.argv[2:] == ['bootstrap'] and not sys.stdout.isatty():
        bootstrap(directory)
    else:
        raise SystemExit('Use the local installer')
