"""Shared helpers. Commands never print their output, because it could hold test credentials."""
from pathlib import Path
import ssl
import subprocess
import time

REPO = Path(__file__).resolve().parents[2]


class RehearsalError(Exception):
    """A problem to show as it is."""


def run(*args, cwd=REPO, env=None, data=None, timeout=1800):
    result = subprocess.run([str(a) for a in args], cwd=cwd, env=env, input=data, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RehearsalError(f'"{Path(str(args[0])).name} {args[1]}" failed with code {result.returncode}.')
    return result.stdout


def wait(what, check, limit=120, pause=2):
    end = time.monotonic() + limit
    while True:
        value = check()
        if value:
            return value
        if time.monotonic() >= end:
            raise RehearsalError(f'Timed out while waiting for {what}.')
        time.sleep(pause)


def local_trust(folder):
    context = ssl.create_default_context(cafile=folder / 'ca.pem')
    # The local test certificates have no authority key identifier.
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return context
