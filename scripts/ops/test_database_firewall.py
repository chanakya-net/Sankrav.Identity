import contextlib
import io
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

import database_firewall
from azure_release import ReleaseError


class FakeAzure:
    """Answers the az commands that the tool uses and keeps the firewall rules."""

    def __init__(self, rules=()):
        self.apps = ['20.0.0.10', '20.0.0.9']
        self.jobs = ['20.0.0.9', '4.0.0.1']
        self.rules = {f'allow-{address.replace(".", "-")}': address for address in rules}
        self.refusals = {}
        self.created = []
        self.lock = threading.Lock()

    def __call__(self, *arguments):
        options = dict(zip(arguments, arguments[1:]))
        if arguments[:2] == ('containerapp', 'list'):
            return self.apps
        if arguments[:3] == ('containerapp', 'job', 'list'):
            return self.jobs
        if arguments[:3] == ('postgres', 'flexible-server', 'show'):
            return '/servers/dev'
        if 'list' in arguments:
            return list(self.rules.values())
        return self.create(options['--name'], options['--start-ip-address'], options['--end-ip-address'])

    def create(self, name, start, end):
        with self.lock:
            if self.refusals.get(start, 0) > 0:
                self.refusals[start] -= 1
                raise ReleaseError('refused')
            assert start == end
            self.rules[name] = start
            self.created.append(start)
        return {}


class DatabaseFirewallTests(unittest.TestCase):
    def run_tool(self, azure):
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / 'firewall-import.tf'
            with (mock.patch.object(database_firewall, 'az', azure),
                  mock.patch.object(database_firewall, 'IMPORT_FILE', target),
                  contextlib.redirect_stdout(output), contextlib.redirect_stderr(output)):
                code = database_firewall.main()
            return code, output.getvalue(), target.read_text() if target.exists() else None

    def test_adds_only_missing_addresses(self):
        azure = FakeAzure(rules=['20.0.0.9'])
        code, output, _ = self.run_tool(azure)
        self.assertEqual(0, code)
        self.assertEqual({'4.0.0.1', '20.0.0.10'}, set(azure.created))
        self.assertIn('allow-4-0-0-1', azure.rules)
        self.assertIn('container_apps_outbound_ips = ["4.0.0.1", "20.0.0.9", "20.0.0.10"]', output)

    def test_changes_nothing_when_complete(self):
        azure = FakeAzure(rules=['20.0.0.9', '20.0.0.10', '4.0.0.1'])
        code, _, _ = self.run_tool(azure)
        self.assertEqual((0, []), (code, azure.created))

    def test_writes_import_block_for_opentofu(self):
        _, _, block = self.run_tool(FakeAzure())
        self.assertIn('setintersection(var.container_apps_outbound_ips, ["4.0.0.1", "20.0.0.9", "20.0.0.10"])', block)
        self.assertIn('"/servers/dev/firewallRules/allow-${replace(each.value, ".", "-")}"', block)

    def test_tries_again_after_refusal(self):
        azure = FakeAzure()
        azure.refusals = {'4.0.0.1': 1}
        code, output, _ = self.run_tool(azure)
        self.assertEqual(0, code)
        self.assertIn('4.0.0.1: refused', output)
        self.assertIn('4.0.0.1', azure.rules.values())

    def test_stops_when_address_keeps_failing(self):
        azure = FakeAzure()
        azure.refusals = {'4.0.0.1': 99}
        code, output, block = self.run_tool(azure)
        self.assertEqual((1, None), (code, block))
        self.assertIn('1 addresses are still missing', output)

    def test_stops_when_azure_reports_no_addresses(self):
        azure = FakeAzure()
        azure.jobs = []
        code, output, block = self.run_tool(azure)
        self.assertEqual((1, None), (code, block))
        self.assertIn('no outbound addresses', output)


if __name__ == '__main__':
    unittest.main()
