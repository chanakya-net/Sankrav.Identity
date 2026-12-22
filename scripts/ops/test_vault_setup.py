import base64
import contextlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
from pathlib import Path
import re
import threading
import unittest
from unittest import mock

import vault_setup

DEV = Path(__file__).resolve().parents[2] / 'infra/azure/envs/dev'
LICENSE_KEY = 'a1' * 20
ANSWERS = ['smtp.example.com', 'mailer-login', 'p@ss word=1', 'no-reply@example.com', LICENSE_KEY]


class FakeVault(HTTPServer):
    """Speaks the part of the Key Vault API that the tool uses."""

    def __init__(self):
        super().__init__(('127.0.0.1', 0), FakeVaultRequests)
        self.stored = {}
        self.refuse = None


class FakeVaultRequests(BaseHTTPRequestHandler):
    def do_GET(self):
        kind, name, _ = self.path.split('?')[0].strip('/').split('/')
        self.reply({'value': [{'id': name}] if (kind, name) in self.server.stored else []})

    def do_POST(self):
        self.store()

    def do_PUT(self):
        self.store()

    def store(self):
        kind, name, *_ = self.path.split('?')[0].strip('/').split('/')
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if self.server.refuse is None:
            self.server.stored[kind, name] = body
        self.reply({})

    def reply(self, body):
        assert self.headers['Authorization'] == 'Bearer test-token'
        data = json.dumps(body).encode()
        self.send_response(self.server.refuse or 200)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


class VaultSetupTests(unittest.TestCase):
    def setUp(self):
        self.server = FakeVault()
        thread = threading.Thread(target=self.server.serve_forever)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)

    def run_tool(self, command, answers=(), terminal=True):
        output = io.StringIO()
        replies = iter(answers)
        url = f'http://127.0.0.1:{self.server.server_port}'
        with (
            mock.patch('builtins.input', lambda _: next(replies)),
            mock.patch('getpass.getpass', lambda _: next(replies)),
            mock.patch('sys.stdin') as stdin,
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(output),
        ):
            stdin.isatty.return_value = terminal
            code = vault_setup.main([command] if command else [], lambda _: vault_setup.Vault(url, lambda: 'test-token'))
        self.assertIsNone(next(replies, None), 'every answer should have been asked for')
        return code, output.getvalue()

    def secret(self, name):
        return self.server.stored['secrets', name]['value']

    def test_generated_items_have_the_format_the_apps_expect_and_stay_private(self):
        code, output = self.run_tool('generate')
        self.assertEqual(0, code)
        for name in vault_setup.SIGNING_KEYS:
            self.assertEqual({'kty': 'RSA', 'key_size': 2048, 'key_ops': ['sign', 'verify']}, self.server.stored['keys', name])
        for name in vault_setup.WRAPPING_KEYS:
            self.assertEqual(['wrapKey', 'unwrapKey'], self.server.stored['keys', name]['key_ops'])
        values = [self.secret(name) for name in vault_setup.RANDOM_SECRETS]
        self.assertEqual(len(values), len(set(values)))
        for value in values:
            self.assertEqual(32, len(base64.b64decode(value, validate=True)))
            self.assertNotIn(value, output)
        self.assertEqual('ok', self.secret(vault_setup.HEALTH_PROBE))

    def test_generating_again_replaces_nothing(self):
        self.run_tool('generate')
        before = dict(self.server.stored)
        _, output = self.run_tool('generate')
        self.assertEqual(before, self.server.stored)
        self.assertEqual(9, output.count('already there'))

    def test_entered_values_are_saved_and_never_repeated(self):
        code, output = self.run_tool('enter', ANSWERS)
        self.assertEqual(0, code)
        self.assertEqual(
            [*ANSWERS[:4], 'api-key=' + LICENSE_KEY],
            [self.secret(item.name) for item in vault_setup.ITEMS])
        for item in vault_setup.ITEMS:
            self.assertIn(item.title, output)
        for value in ANSWERS[1:3] + ANSWERS[4:]:
            self.assertNotIn(value, output)

    def test_running_without_a_command_asks_for_the_values(self):
        code, _ = self.run_tool(None, ANSWERS)
        self.assertEqual(0, code)
        self.assertEqual(ANSWERS[2], self.secret('dotplus-smtp-password'))

    def test_wrong_values_are_asked_for_again(self):
        answers = ['https://smtp.example.com:587', ANSWERS[0], *ANSWERS[1:3], 'not-an-address', ANSWERS[3]]
        code, output = self.run_tool('enter', [*answers, 'NRAK-' + 'A' * 35, 'too-short', 'api-key=' + LICENSE_KEY])
        self.assertEqual(0, code)
        self.assertIn('USER key', output)
        self.assertEqual('smtp.example.com', self.secret('dotplus-smtp-host'))
        self.assertEqual('api-key=' + LICENSE_KEY, self.secret('otlp-headers'))

    def test_items_can_be_skipped_and_added_later(self):
        _, output = self.run_tool('enter', [*ANSWERS[:4], ''])
        self.assertNotIn(('secrets', 'otlp-headers'), self.server.stored)
        self.assertIn('Still to add: NEW RELIC LICENSE KEY', output)
        self.run_tool('enter', ['', 'n', '', 'no', LICENSE_KEY])
        self.assertEqual('api-key=' + LICENSE_KEY, self.secret('otlp-headers'))
        self.assertEqual(ANSWERS[2], self.secret('dotplus-smtp-password'))

    def test_saved_value_is_replaced_only_after_confirmation(self):
        self.run_tool('enter', ANSWERS)
        self.run_tool('enter', ['', '', 'y', 'new-password', '', ''])
        self.assertEqual('new-password', self.secret('dotplus-smtp-password'))
        self.assertEqual(ANSWERS[1], self.secret('dotplus-smtp-username'))

    def test_missing_permission_is_explained(self):
        self.server.refuse = 403
        code, output = self.run_tool('generate')
        self.assertEqual(1, code)
        self.assertIn('needs the temporary vault roles', output)

    def test_values_cannot_be_piped_in(self):
        with self.assertRaises(SystemExit):
            self.run_tool('enter', terminal=False)
        self.assertEqual({}, self.server.stored)

    def test_status_counts_every_item(self):
        self.run_tool('generate')
        _, output = self.run_tool('status')
        self.assertIn('9 of 14 items', output)

    def test_items_match_the_names_the_apps_may_read(self):
        variables = (DEV / 'variables.tf').read_text()
        settings = (DEV / 'settings.tf').read_text()
        access = (DEV / 'main.tf').read_text().split('access = {')[1]
        key_ids = dict(re.findall(r'(signing|encryption|data_protection)\s+= "([^"]+)"', variables))
        event_key = re.search(r'variable "event_key_ids".*?default\s+= \["([^"]+)"\]', variables, re.S)[1]
        granted = {re.sub(r'\$\{var\.key_ids\.(\w+)\}', lambda match: key_ids[match[1]], name)
                   for name in re.findall(r'"((?:account|identity)-[^"]+)"', access)}
        granted |= set(re.findall(r'"(dotplus-smtp-[^"]+)"', settings))
        granted.add(re.search(r'telemetry_secret_name\s+= "([^"]+)"', settings)[1])
        login_key = re.search(r'variable "admin_login_key_id".*?default\s+= "([^"]+)"', variables, re.S)[1]
        self.assertEqual({key_ids['signing'], event_key}, set(vault_setup.SIGNING_KEYS))
        self.assertEqual((login_key,), vault_setup.WRAPPING_KEYS)
        self.assertEqual(
            granted, {*vault_setup.RANDOM_SECRETS, vault_setup.HEALTH_PROBE, *(item.name for item in vault_setup.ITEMS)})


if __name__ == '__main__':
    unittest.main()
