"""Fill the Identity Key Vault without displaying, logging or writing any value to disk.

  python3 scripts/ops/vault_setup.py            paste the email login and the New Relic key (same as "enter")
  python3 scripts/ops/vault_setup.py status     show which items exist
  python3 scripts/ops/vault_setup.py generate   create the keys and random secrets

Uses the account signed in to the Azure CLI, which needs the "Key Vault Crypto Officer" and "Key Vault Secrets Officer" roles
on the vault. Nothing that already exists is replaced unless you confirm it.
"""
import argparse
import base64
from dataclasses import dataclass
import getpass
import json
import re
import secrets
import subprocess
import sys
import time
from typing import Callable
import urllib.error
import urllib.request
import warnings

API_VERSION = '7.4'
SIGNING_KEYS = ('kid-dev-2026-12', 'ekid-dev-2026-12')
# Encrypts other keys and signs nothing.
WRAPPING_KEYS = ('admin-login-2026-12',)
RANDOM_SECRETS = (
    'account-delivery-v1',
    'account-mfa-v1',
    'account-proof-v1',
    'identity--dp-master-key--dp-dev-2026-12',
    'identity--encryption-key--enc-dev-2026-12',
)
HEALTH_PROBE = 'identity--health-probe'


class SetupError(Exception):
    """A problem to show as one plain sentence."""


def check_host(value):
    if not re.fullmatch(r'(?=.{4,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}', value):
        raise ValueError('That is not a server name. Leave out https:// and the port number.')
    return value.lower()


def check_sender(value):
    if not re.fullmatch(r'[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+', value):
        raise ValueError('That is not a plain email address.')
    return value


def check_license_key(value):
    key = value.removeprefix('api-key=')
    if key.startswith('NRAK'):
        raise ValueError('That is a New Relic USER key. Identity needs the license key, type "Ingest - License".')
    if not re.fullmatch(r'[A-Za-z0-9]{40}', key):
        raise ValueError(f'A New Relic license key has 40 letters and digits. This has {len(key)} characters.')
    return 'api-key=' + key


@dataclass(frozen=True)
class Item:
    name: str
    title: str
    what: str
    example: str
    hidden: bool
    check: Callable[[str], str] = lambda value: value


ITEMS = (
    Item(
        'dotplus-smtp-host', 'SMTP SERVER NAME', 'The mail server Identity sends email through. The same one IntelliBill uses.',
        'smtp.example.com', False, check_host),
    Item(
        'dotplus-smtp-username', 'SMTP USERNAME', 'The login name for that mail server. It is often an email address or an ID.',
        'mailer@example.com', True),
    Item(
        'dotplus-smtp-password', 'SMTP PASSWORD', 'The password, or SMTP key, that belongs to the username you just entered.',
        'a long mix of letters, digits and symbols', True),
    Item(
        'dotplus-smtp-from-email', 'SENDER EMAIL ADDRESS', 'The address people see in the From line. The provider must allow it.',
        'no-reply@example.com', False, check_sender),
    Item(
        'otlp-headers', 'NEW RELIC LICENSE KEY',
        'Lets Identity send logs. Create it at https://one.eu.newrelic.com/api-keys with key type "Ingest - License".',
        '40 letters and digits. A key that starts with NRAK is the wrong type', True, check_license_key),
)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


class Vault:
    def __init__(self, url, token):
        self._url = url
        self._token = token
        self._opener = urllib.request.build_opener(NoRedirect)

    def exists(self, kind, name):
        try:
            return bool(self._call('GET', f'{kind}/{name}/versions')['value'])
        except FileNotFoundError:
            return False

    def create_key(self, name, operations):
        self._call('POST', f'keys/{name}/create', {'kty': 'RSA', 'key_size': 2048, 'key_ops': operations})

    def set_secret(self, name, value):
        self._call('PUT', f'secrets/{name}', {'value': value})

    def _call(self, method, path, body=None):
        request = urllib.request.Request(
            f'{self._url}/{path}?api-version={API_VERSION}',
            data=None if body is None else json.dumps(body).encode(),
            headers={'Authorization': 'Bearer ' + self._token(), 'Content-Type': 'application/json'},
            method=method)
        try:
            with self._opener.open(request, timeout=30) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            with error:
                raise explain(error.code, path) from None
        except (urllib.error.URLError, TimeoutError):
            raise SetupError('Cannot reach the vault. Check the network connection and try again.') from None


def explain(status, path):
    if status == 404:
        return FileNotFoundError(path)
    if status in (401, 403):
        return SetupError(
            'Azure refused. Your account needs the temporary vault roles. After they are added, wait about 5 minutes and try again.')
    if status == 409:
        return SetupError(f'{path.split("/")[1]} was deleted earlier and its name is still reserved. Recover it instead of recreating it.')
    return SetupError(f'The vault answered with error {status}. Nothing was saved for this item.')


def azure_token():
    """Return a function that keeps a short-lived Azure token in memory."""
    cached = {'value': '', 'until': 0.0}

    def token():
        if time.monotonic() >= cached['until']:
            result = subprocess.run(
                ['az', 'account', 'get-access-token', '--resource', 'https://vault.azure.net', '--query', 'accessToken', '-o', 'tsv'],
                capture_output=True, text=True, check=False)
            if result.returncode != 0 or not result.stdout.strip():
                raise SetupError('Sign in to Azure first with: az login')
            cached.update(value=result.stdout.strip(), until=time.monotonic() + 240)
        return cached['value']

    return token


def status(vault):
    missing = 0
    rows = [('keys', name) for name in (*SIGNING_KEYS, *WRAPPING_KEYS)]
    rows += [('secrets', name) for name in (*RANDOM_SECRETS, HEALTH_PROBE, *(item.name for item in ITEMS))]
    for kind, name in rows:
        found = vault.exists(kind, name)
        missing += not found
        print(f'  {"saved  " if found else "MISSING"}  {name}')
    print(f'\n{len(rows) - missing} of {len(rows)} items are in the vault.')


def generate(vault):
    for name in SIGNING_KEYS:
        create_missing(vault, 'keys', name, lambda name=name: vault.create_key(name, ['sign', 'verify']))
    for name in WRAPPING_KEYS:
        create_missing(vault, 'keys', name, lambda name=name: vault.create_key(name, ['wrapKey', 'unwrapKey']))
    for name in RANDOM_SECRETS:
        value = base64.b64encode(secrets.token_bytes(32)).decode()
        create_missing(vault, 'secrets', name, lambda name=name, value=value: vault.set_secret(name, value))
    create_missing(vault, 'secrets', HEALTH_PROBE, lambda: vault.set_secret(HEALTH_PROBE, 'ok'))


def create_missing(vault, kind, name, create):
    if vault.exists(kind, name):
        print(f'  kept     {name} (already there)')
        return
    create()
    print(f'  created  {name}')


def enter(vault):
    print('Paste each value, then press Enter. To skip an item and add it later, press Enter without pasting anything.')
    skipped = []
    for number, item in enumerate(ITEMS, 1):
        print(f'\n[{number} of {len(ITEMS)}] {item.title}\n  {item.what}\n  Looks like: {item.example}')
        if vault.exists('secrets', item.name) and input('  Already saved. Replace it? Type y for yes: ').strip().lower() != 'y':
            print('  Kept the saved value.')
            continue
        value = ask(item)
        if value is None:
            skipped.append(item.title)
            print('  Skipped. Nothing was saved for this item.')
            continue
        vault.set_secret(item.name, value)
        print(f'  Saved in Key Vault as {item.name}.')
    print('\nFinished.' if not skipped else f'\nFinished. Still to add: {", ".join(skipped)}. Run this command again when you have them.')


def ask(item):
    """Return the checked value, or None when the person skips the item."""
    while True:
        if item.hidden:
            raw = getpass.getpass(f'  Paste the {item.title} here (it stays invisible): ')
        else:
            raw = input(f'  Paste the {item.title} here: ')
        value = raw.strip()
        if not value:
            return None
        if not value.isprintable():
            print('  That contains hidden control characters. Copy it again and paste it once more.')
            continue
        try:
            checked = item.check(value)
        except ValueError as problem:
            print(f'  {problem} Please try again.')
            continue
        if item.hidden:
            print(f'  Received {len(value)} characters.')
        return checked


def main(arguments=None, connect=lambda name: Vault(f'https://{name}.vault.azure.net', azure_token())):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', nargs='?', default='enter', choices=('enter', 'status', 'generate'))
    parser.add_argument('--vault', default='kv-sankrav-id-dev', help='vault name (default: %(default)s)')
    options = parser.parse_args(arguments)
    if not re.fullmatch(r'[a-z][a-z0-9-]{1,22}[a-z0-9]', options.vault):
        parser.error('invalid vault name')
    if options.command == 'enter' and not sys.stdin.isatty():
        parser.error('run "enter" yourself in a terminal window, so that hidden values stay hidden')
    # Stop instead of showing a password when the terminal cannot hide it.
    warnings.simplefilter('error', getpass.GetPassWarning)
    print(f'Key Vault: {options.vault}\n')
    try:
        {'status': status, 'generate': generate, 'enter': enter}[options.command](connect(options.vault))
    except SetupError as problem:
        print(f'\nStopped: {problem}', file=sys.stderr)
        return 1
    except getpass.GetPassWarning:
        print('\nStopped: this terminal cannot hide what you paste. Use the Terminal app.', file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print('\nStopped. Items already saved are kept.', file=sys.stderr)
        return 130
    return 0


if __name__ == '__main__':
    sys.exit(main())
