"""Runs without Docker or Azure. A local TLS server stands in for Publisher."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).parent))
import checks  # noqa: E402
from common import RehearsalError, wait  # noqa: E402
import garage  # noqa: E402
import operators  # noqa: E402
import publisher  # noqa: E402
import stack as stacks  # noqa: E402

SITE, RECEIVER = 'https://garage.example.com', 'https://garage-receiver.example.com'


def candidate(**changes):
    app = dict(product='garage', redirectUris=[SITE + '/api/identity/callback'], logoutUris=[SITE + '/auth/logout-callback'],
               eventEndpointUri=RECEIVER + '/internal/identity/events',
               backchannelLogoutUri=RECEIVER + '/internal/identity/backchannel-logout',
               scopes=['openid', 'profile', 'email'], sharedDeviceDefault=False)
    options = dict(invitations=True, invitationDays=7, boundEnrollment=True, signInAfterSetup=False, eventConfirmation=False)
    app.update(changes.pop('app', {}))
    return dict(options | changes, registration=app)


def item(digest='A' * 64, product='garage'):
    return dict(operation='11111111-1111-4111-8111-111111111111', digest=digest, candidate=candidate(app=dict(product=product)))


class PublisherStub:
    """Accepts one client certificate, as the real service does."""

    def __init__(self, folder):
        self.items, self.reports, self.status = [], [], 204
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.answer(200, json.dumps(stub.items).encode())

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                stub.reports.append((self.path, body))
                self.answer(stub.status, b'')

            def answer(self, status, body):
                if not self.connection.getpeercert(binary_form=True):
                    status, body = 401, b''
                self.send_response(status)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(folder / 'test.pem', folder / 'test.key')
        context.load_verify_locations(folder / 'test.pem')
        context.verify_mode = ssl.CERT_OPTIONAL
        self.server = HTTPServer(('127.0.0.1', 0), Handler)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.address = f'https://localhost:{self.server.server_port}'

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class PublisherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.folder = Path(cls.temporary.name)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', cls.folder / 'test.key', '-out',
                        cls.folder / 'test.pem', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost'],
                       check=True, capture_output=True)

    def setUp(self):
        self.stub = PublisherStub(self.folder)
        self.addCleanup(self.stub.close)

    def create(self, certificate=True):
        context = ssl.create_default_context(cafile=self.folder / 'test.pem')
        if certificate:
            context.load_cert_chain(self.folder / 'test.pem', self.folder / 'test.key')
        return publisher.Publisher(self.stub.address, context)

    def test_finds_only_the_wanted_product_and_version(self):
        self.stub.items = [item(product='retail'), item()]
        self.assertEqual('garage', self.create().waiting('garage')['candidate']['registration']['product'])
        self.assertIsNone(self.create().waiting('garage', 'B' * 64))

    def test_a_missing_certificate_is_explained(self):
        with self.assertRaisesRegex(RehearsalError, 'does not accept this certificate'):
            self.create(certificate=False).waiting('garage')

    def test_failed_results_are_sent_as_they_are(self):
        self.create().report(item(), 'https://test.example.com', 'garage-1', dict(callback=True, events=False))
        path, body = self.stub.reports[0]
        self.assertEqual('/rehearsals/' + item()['operation'], path)
        self.assertEqual(dict(callback=True, events=False), body['results'])

    def test_a_refused_report_is_an_error(self):
        self.stub.status = 409
        with self.assertRaisesRegex(RehearsalError, '409'):
            self.create().report(item(), 'https://test.example.com', 'garage-1', {})

    def test_only_https_addresses_are_used(self):
        for address in ('http://publisher.example.com', 'https://publisher.example.com/other', 'publisher.example.com'):
            with self.assertRaises(RehearsalError):
                publisher.Publisher(address, None)


class RehearsalTests(unittest.TestCase):
    def test_settings_keep_every_path_and_option(self):
        wanted = publisher.settings(candidate())
        self.assertEqual('/api/identity/callback', wanted['callback'])
        self.assertEqual('/internal/identity/backchannel-logout', wanted['backchannel'])
        self.assertEqual(['email', 'openid', 'profile'], wanted['scopes'])
        self.assertEqual([], checks.unsupported(wanted))

    def test_several_web_addresses_are_refused(self):
        with self.assertRaises(RehearsalError):
            publisher.settings(candidate(app=dict(redirectUris=[SITE + '/a', SITE + '/b'])))

    def test_settings_without_a_real_test_are_refused(self):
        for name in ('invitations', 'boundEnrollment', 'signInAfterSetup', 'eventConfirmation'):
            changed = candidate(**{name: not candidate()[name]})
            self.assertEqual(1, len(checks.unsupported(publisher.settings(changed))), name)

    def test_operators_sign_in_again_after_the_wait_for_a_request(self):
        stack = stacks.Stack.__new__(stacks.Stack)
        stack.owner, stack.reviewer, stack.server = Mock(), Mock(), {}

        def register(*_):
            stack.owner.sign_in.assert_called_once_with()
            stack.reviewer.sign_in.assert_called_once_with()

        with patch.object(stacks.operators, 'register', side_effect=register) as registered:
            stack.register(publisher.settings(candidate()))
        registered.assert_called_once()

    def test_a_failed_browser_test_proves_nothing(self):
        stack = Mock()
        stack.browse.return_value = False
        self.assertEqual(dict(callback=False), checks.measure(stack, publisher.settings(candidate())))

    def test_missing_records_fail_their_checks(self):
        stack = Mock()
        stack.browse.return_value, stack.calls.return_value = True, []
        stack.query.side_effect = lambda sql: [] if sql == checks.SIGNED_IN else dict(sent=0, open=1) if sql == checks.EVENTS else 0
        with patch.object(checks, 'settle', side_effect=lambda check: check()):
            results = checks.measure(stack, publisher.settings(candidate()))
        self.assertEqual(['enrollment'], [name for name, passed in results.items() if passed])

    def test_an_expired_request_waits_for_the_next_one(self):
        live = Mock()
        live.waiting.side_effect = [None, item()]
        with patch.object(garage, 'say'):
            garage.send(live, item(), 'garage-1', dict(callback=True))
        live.report.assert_called_once_with(item(), garage.stacks.ISSUER, 'garage-1', dict(callback=True))

    def test_results_are_never_sent_for_another_version(self):
        live = Mock()
        live.waiting.return_value = item('B' * 64)
        with self.assertRaisesRegex(RehearsalError, 'changed'):
            garage.send(live, item(), 'garage-1', dict(callback=True))
        live.report.assert_not_called()

    def test_one_time_codes_match_the_standard(self):
        # RFC 6238, appendix B, at 59 seconds.
        self.assertEqual('287082', operators.one_time_code('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 1))

    def test_waiting_ends(self):
        with self.assertRaisesRegex(RehearsalError, 'Timed out while waiting for nothing'):
            wait('nothing', lambda: None, 0, 0)


if __name__ == '__main__':
    unittest.main()
