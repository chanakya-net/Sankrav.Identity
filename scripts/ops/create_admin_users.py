"""Create the first two Admin users. Run it yourself in a terminal window.

  python3 scripts/ops/create_admin_users.py            create both users
  python3 scripts/ops/create_admin_users.py --check    try the questions without connecting to Azure or saving anything

You choose each name and type each password, which stays invisible. The command then shows a setup key for your authenticator app and
asks for the code, so a user is saved only when its app works. Only a hash of each password is saved. Nothing is written to disk.

Uses the account signed in to the Azure CLI, which must be the PostgreSQL administrator, and Docker for the database client.
Your internet address needs a temporary database firewall rule.
"""
import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import struct
import subprocess
import sys
import time
import uuid
import warnings

BOOTSTRAP = Path(__file__).resolve().parents[1] / 'db/bootstrap-operator-pair.py'
GROUP = 'Sankrav-dev-Identity'
SERVER = 'psql-sankrav-identity-dev'
DATABASE = 'sankrav_identity'
CLIENT_IMAGE = 'postgres:17-alpine'
HASH_ROUNDS = 210_000
SHORTEST_PASSWORD = 12
LEFTOVER = 'The temporary database permission is still there. Ask for it to be removed.'
GRANTS = [
    'users.read', 'users.disable', 'users.enable', 'users.close', 'users.withdraw-contact-verification', 'audit.read', 'audit.export',
    'settings.read', 'settings.manage', 'applications.read', 'applications.manage', 'applications.validate', 'applications.approve',
    'applications.publish', 'applications.emergency', 'keys.read', 'keys.manage', 'events.read', 'events.manage', 'operators.read',
    'operators.invite', 'operators.manage', 'operators.recover', 'roles.read', 'roles.propose', 'roles.approve', 'sessions.read',
    'sessions.revoke', 'policies.read', 'policies.propose', 'policies.approve', 'cases.read', 'cases.claim', 'cases.propose',
    'cases.decide', 'cases.activate', 'cases.evidence',
]


class SetupError(Exception):
    """A problem to show as one plain sentence."""


def hash_password(password):
    """Return the format that ASP.NET Core Identity reads: version 3, PBKDF2 with HMAC-SHA512."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac('sha512', password.encode(), salt, HASH_ROUNDS, 32)
    return base64.b64encode(b'\x01' + struct.pack('>III', 2, HASH_ROUNDS, len(salt)) + salt + digest).decode()


def code_at(key, step):
    digest = hmac.new(base64.b32decode(key), struct.pack('>Q', step), hashlib.sha1).digest()
    start = digest[-1] & 15
    return f'{(int.from_bytes(digest[start:start + 4]) & 0x7FFFFFFF) % 1_000_000:06d}'


def ask_name(taken):
    while True:
        name = input('  Choose a user name (letters, digits, dots and dashes): ').strip().lower()
        if not re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,48}[a-z0-9]', name):
            print('  Use 3 to 50 letters, digits, dots or dashes.')
        elif name in taken:
            print('  The other user already has that name.')
        else:
            return name


def ask_password():
    while True:
        password = getpass.getpass(f'  Type the password, at least {SHORTEST_PASSWORD} characters (it stays invisible): ')
        if not SHORTEST_PASSWORD <= len(password) <= 256 or not password.isprintable():
            print(f'  Use {SHORTEST_PASSWORD} to 256 ordinary characters.')
        elif getpass.getpass('  Type the same password again: ') != password:
            print('  The two passwords differ. Try again.')
        else:
            return password


def confirm_app(name):
    """Show a new setup key and return it once the authenticator app gives the right code."""
    key = base64.b32encode(secrets.token_bytes(20)).decode()
    print(f'\n  In your authenticator app choose "Add account", then "Enter a setup key".\n'
          f'    Account name:  Sankrav Admin Dev ({name})\n'
          f'    Setup key:     {" ".join(key[i:i + 4] for i in range(0, len(key), 4))}\n'
          f'    Type of key:   Time based')
    while True:
        code = input('  Type the 6-digit code the app shows now: ').strip().replace(' ', '')
        step = int(time.time()) // 30
        if any(hmac.compare_digest(code.encode(), code_at(key, near).encode()) for near in (step - 1, step, step + 1)):
            print('  The app works.')
            return key
        print('  That code does not match. Check the setup key and the clock of your phone, then try the next code.')


def ask_users():
    users = []
    for number in (1, 2):
        print(f'\nUSER {number} OF 2')
        name = ask_name({user['Name'] for user in users})
        password_hash = hash_password(ask_password())
        users.append({
            'Name': name, 'Version': str(uuid.uuid4()), 'PasswordHash': password_hash, 'Secret': confirm_app(name),
            'Grants': GRANTS, 'VerifiedEnrollmentRef': 'authenticator code confirmed at setup'})
    return users


def render(users):
    document = json.dumps({'Environment': 'Production', 'DatabaseName': DATABASE, 'Operators': users})
    result = subprocess.run(
        [sys.executable, str(BOOTSTRAP), 'Production'], input=document, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise SetupError(f'The users were not accepted: {result.stderr.strip()}')
    return 'SET ROLE identity_deployer;\n' + result.stdout + '\nRESET ROLE;\n'


def az(*arguments):
    result = subprocess.run(
        ['az', *arguments, '--only-show-errors', '--output', 'tsv'], capture_output=True, text=True, check=False)
    if result.returncode != 0 or not result.stdout.strip():
        raise SetupError('Sign in to Azure first with: az login')
    return result.stdout.strip()


def administrator():
    """Return the signed-in person's database login. For a guest account it differs from the name used to sign in to Azure."""
    person = az('ad', 'signed-in-user', 'show', '--query', 'id')
    logins = az('postgres', 'flexible-server', 'microsoft-entra-admin', 'list', '--resource-group', GROUP, '--server-name', SERVER,
                '--query', '[].[objectId, principalName]')
    for line in logins.splitlines():
        object_id, name = line.split('\t')
        if object_id == person:
            return name
    raise SetupError('The account signed in to Azure is not an administrator of the database.')


def connect():
    """Return a function that sends SQL to the database as the signed-in administrator."""
    environment = {
        **os.environ, 'PGUSER': administrator(),
        'PGPASSWORD': az('account', 'get-access-token', '--resource-type', 'oss-rdbms', '--query', 'accessToken')}
    address = f'host={SERVER}.postgres.database.azure.com dbname=postgres sslmode=verify-full sslrootcert=system connect_timeout=15'

    def send(sql):
        return subprocess.run(
            ['docker', 'run', '--rm', '--interactive', '--env', 'PGUSER', '--env', 'PGPASSWORD', CLIENT_IMAGE,
             'psql', '--no-psqlrc', '--quiet', '--tuples-only', '--no-align', address],
            input=sql, env=environment, capture_output=True, text=True, check=False)

    return send


def send_as_owner(send, sql):
    """Run SQL in the Identity database, which the administrator can open only while it is a member of the owner's role."""
    result = send('\\set ON_ERROR_STOP on\nGRANT identity_deployer TO CURRENT_USER WITH INHERIT TRUE, SET TRUE;\n'
                  f'\\connect {DATABASE}\n{sql}')
    # Always take the membership away again, also after a failure.
    cleanup = send('REVOKE identity_deployer FROM CURRENT_USER GRANTED BY CURRENT_USER;')
    return result, cleanup.returncode == 0


def confirm_ready(send):
    result, cleaned = send_as_owner(send, """SELECT to_regclass('admin.operator_account') IS NULL AS missing \\gset
\\if :missing
  \\echo missing
\\else
  SELECT CASE WHEN count(*) = 0 THEN 'empty' ELSE 'used' END FROM admin.operator_account;
\\endif
""")
    if result.returncode != 0:
        raise SetupError('Cannot open the database. Check the temporary firewall rule, Docker and "az login".')
    if not cleaned:
        raise SetupError(LEFTOVER)
    if result.stdout.strip() == 'missing':
        raise SetupError("Admin's tables do not exist yet. Run the migration job first.")
    # The database would keep the old users and ignore the new ones.
    if result.stdout.strip() != 'empty':
        raise SetupError('Admin already has users. Nothing was changed.')


def save(send, users):
    result, cleaned = send_as_owner(send, render(users))
    if result.returncode != 0:
        raise SetupError('The database refused the users, so neither was created.')
    if not cleaned:
        raise SetupError(f'Both users were created. {LEFTOVER}')


def main(arguments=None, open_database=connect):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--check', action='store_true', help='ask the questions but save nothing')
    options = parser.parse_args(arguments)
    if not sys.stdin.isatty():
        parser.error('run this yourself in a terminal window, so that the passwords stay hidden')
    # Stop instead of showing a password when the terminal cannot hide it.
    warnings.simplefilter('error', getpass.GetPassWarning)
    try:
        send = None if options.check else open_database()
        if send:
            confirm_ready(send)
        users = ask_users()
        if send is None:
            render(users)
            print('\nThis was only a check. Nothing was saved. Remove both accounts from your authenticator app.')
            return 0
        save(send, users)
        print(f'\nBoth users are saved: {users[0]["Name"]} and {users[1]["Name"]}.')
    except SetupError as problem:
        print(f'\nStopped: {problem}', file=sys.stderr)
        return 1
    except getpass.GetPassWarning:
        print('\nStopped: this terminal cannot hide what you type. Use the Terminal app.', file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print('\nStopped. Nothing was saved.', file=sys.stderr)
        return 130
    return 0


if __name__ == '__main__':
    sys.exit(main())
