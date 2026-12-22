"""Tests Garage against a separate copy of Identity and reports the results to Publisher.

Start it before you select "Run final checks" in Admin. It needs Docker, Bun, Git and OpenSSL.
"""
import argparse
from datetime import datetime, timezone
from pathlib import Path
import ssl
import sys

import checks
from common import RehearsalError, wait
from publisher import Publisher, settings
import stack as stacks


def say(text):
    print(text, flush=True)


def connect(args):
    context = ssl.create_default_context()
    try:
        context.load_cert_chain(args.certificate, args.key)
    except (OSError, ssl.SSLError):
        raise RehearsalError('Cannot read the certificate or its key.') from None
    return Publisher(args.publisher, context)


def rehearse(args):
    live = connect(args)
    live.waiting('garage')  # Stop now if Publisher does not accept this certificate.
    stack = stacks.Stack(args.source, args.ref)
    say(f'Testing Garage {stack.garage_commit[:7]} with Identity {stack.identity_commit[:7]}.')
    stack.start(say)
    say('Ready. Select "Run final checks" for Garage in Admin now.')
    item = wait('"Run final checks"', lambda: live.waiting('garage'), 7200, 3)
    wanted = settings(item['candidate'])
    missing = checks.unsupported(wanted)
    if missing:
        raise RehearsalError('No test exists for: ' + ', '.join(missing) + '. Turn it off in the application, or add a test first.')
    say('Registering the same settings in the test copy, then testing sign-in, invitations, events and sign-out.')
    stack.register(wanted)
    results = checks.measure(stack, wanted)
    for name, passed in results.items():
        say(f'  {name}: {"passed" if passed else "FAILED"}')
    evidence = (f'garage-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-identity-{stack.identity_commit[:12]}'
                f'-garage-{stack.garage_commit[:12]}')
    send(live, item, evidence, results)
    say(f'Report sent: {evidence}')
    return 0 if all(results.values()) else 1


def send(live, item, evidence, results):
    # A request ends after five minutes. The approved settings must still be the ones that were tested.
    current = live.waiting('garage')
    if current is None:
        say('The request expired during the tests. Select "Run final checks" again. The results are ready.')
        current = wait('"Run final checks"', lambda: live.waiting('garage'), 3600, 3)
    if current['digest'] != item['digest']:
        raise RehearsalError('The application changed during the tests. Start again.')
    live.report(current, stacks.ISSUER, evidence, results)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    start = commands.add_parser('run', help='test Garage and send the report')
    start.add_argument('--publisher', required=True, help='address of the Publisher that asks for the checks')
    start.add_argument('--certificate', required=True, type=Path, help='certificate of this service')
    start.add_argument('--key', required=True, type=Path, help='private key of the certificate')
    start.add_argument('--source', required=True, help='folder with the Garage repository')
    start.add_argument('--ref', default='origin/main', help='Garage version to test (default: origin/main)')
    start.add_argument('--keep', action='store_true', help='keep the test copies running afterwards')
    commands.add_parser('stop', help='remove the test copies and their data')
    args = parser.parse_args(argv)
    try:
        if args.command == 'stop':
            stacks.remove()
            return 0
        try:
            return rehearse(args)
        finally:
            if not args.keep:
                stacks.remove()
    except RehearsalError as error:
        print(f'Stopped: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
