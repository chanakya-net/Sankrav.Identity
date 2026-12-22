import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import azure_release

DEV = Path(__file__).resolve().parents[2] / 'infra/azure/envs/dev'
NEW = {name: f'ghcr.io/chanakya-net/sankrav-identity-{name}@sha256:{digit * 64}'
       for name, digit in (('host', 'a'), ('worker', 'b'), ('migrations', 'c'))}


class FakeAzure:
    """Answers the az commands that the tool uses and records every change."""

    def __init__(self):
        self.database = 'Ready'
        self.migration = ['Running', 'Succeeded']
        self.unhealthy = set()
        self.names = [*azure_release.APPS.values(), azure_release.MIGRATE_JOB, azure_release.SWITCHES_JOB]
        self.images = {}
        self.stale_answers = 0
        self.copies = {'ca-id-host-dev': ['host-new'], 'ca-id-worker-dev': ['worker-new']}
        self.started = None
        self.changes = []

    def run(self, command, **_):
        words = [word for word in command[1:] if not word.startswith('-')]
        options = dict(zip(command, command[1:]))
        if '--body' in options:
            self.started = (options['--url'], json.loads(options['--body']))
        answer = self.answer(' '.join(words), options.get('-n'), options.get('--image'))
        if isinstance(answer, Exception):
            return subprocess.CompletedProcess(command, 1, '', str(answer))
        return subprocess.CompletedProcess(command, 0, json.dumps(answer), '')

    def answer(self, words, name, image):
        if words.startswith('postgres'):
            return self.database
        if words.startswith('resource list'):
            return self.names
        if words.startswith('containerapp job execution show'):
            return self.migration.pop(0) if len(self.migration) > 1 else self.migration[0]
        if words.startswith('containerapp replica list'):
            return self.copies[name]
        if words.startswith('containerapp job show'):
            return {'name': 'migrations', 'image': NEW['migrations'], 'env': [{'name': 'A', 'value': 'b'}], 'args': ['list-switches'],
                    'resources': {'cpu': 0.25, 'memory': '0.5Gi', 'ephemeralStorage': '1Gi'}, 'imageType': 'ContainerImage'}
        if words.startswith('rest'):
            return 'run-2'
        if words.startswith('containerapp job start'):
            self.changes.append(('start', name))
            return 'run-1'
        if ' update ' in words:
            self.images[name] = image
            self.changes.append(('image', name))
            return name
        if 'IssuerUri' in words:
            return 'https://identity.example.test'
        latest = 'new' if name in self.images else 'old'
        if latest == 'new' and self.stale_answers > 0:
            self.stale_answers -= 1
            latest = 'old'
        ready = 'old' if name in self.unhealthy else latest
        return {'image': self.images.get(name, 'previous'), 'latest': latest, 'ready': ready}


class AzureReleaseTests(unittest.TestCase):
    def setUp(self):
        self.azure = FakeAzure()
        self.pages = []

    def run_tool(self, command, images=None):
        clock = iter(range(0, 10**9, 30))
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'images.json'
            path.write_text(json.dumps({'initial_images': images or NEW}))
            with (
                mock.patch('subprocess.run', self.azure.run),
                mock.patch('time.sleep'),
                mock.patch('time.monotonic', lambda: next(clock)),
                mock.patch('azure_release.answers', lambda url: self.pages.append(url) or True),
                contextlib.redirect_stdout(output),
            ):
                return azure_release.main([command, str(path)]), output.getvalue()

    def test_migration_runs_the_new_image_and_leaves_the_apps_alone(self):
        code, _ = self.run_tool('migrate')
        self.assertEqual(0, code)
        self.assertEqual([('image', 'caj-id-migrate-dev'), ('start', 'caj-id-migrate-dev')], self.azure.changes)
        self.assertEqual(NEW['migrations'], self.azure.images['caj-id-migrate-dev'])

    def test_failed_or_endless_migration_stops_the_release(self):
        for ending in ('Failed', 'Running'):
            self.azure.migration = [ending]
            code, output = self.run_tool('migrate')
            self.assertEqual(1, code)
            self.assertIn('The apps were not changed', output)

    def test_apps_and_jobs_move_to_the_new_images_and_are_checked(self):
        code, _ = self.run_tool('apps')
        self.assertEqual(0, code)
        self.assertEqual({
            'caj-id-migrate-dev': NEW['migrations'], 'caj-id-switches-dev': NEW['migrations'],
            'ca-id-host-dev': NEW['host'], 'ca-id-worker-dev': NEW['worker']}, self.azure.images)
        self.assertEqual([f'https://identity.example.test{page}' for page in azure_release.PAGES], self.pages)

    def test_replaced_copies_are_forgotten_by_naming_the_running_ones(self):
        self.assertEqual(0, self.run_tool('retire')[0])
        url, body = self.azure.started
        self.assertIn('/jobs/caj-id-switches-dev/start', url)
        self.assertEqual({'containers': [{
            'name': 'migrations', 'image': NEW['migrations'], 'env': [{'name': 'A', 'value': 'b'}],
            'resources': {'cpu': 0.25, 'memory': '0.5Gi'}, 'args': ['retire-replicas', 'host-new', 'worker-new']}]}, body)

    def test_unfinished_cleanup_says_that_the_release_is_live(self):
        self.azure.migration = ['Failed']
        code, output = self.run_tool('retire')
        self.assertEqual(1, code)
        self.assertIn('The release is live', output)
        self.azure.started = None
        self.azure.copies['ca-id-worker-dev'] = []
        self.assertIn('worker has no running copy', self.run_tool('retire')[1])
        self.assertIsNone(self.azure.started)

    def test_optional_apps_are_released_only_where_they_exist(self):
        for name, app in azure_release.OPTIONAL_APPS.items():
            images = {**NEW, name: f'ghcr.io/chanakya-net/sankrav-identity-{name}@sha256:' + 'd' * 64}
            self.assertEqual(0, self.run_tool('apps', images)[0])
            self.assertNotIn(app, self.azure.images)
            self.azure.names.append(app)
            self.assertEqual(0, self.run_tool('apps', images)[0])
            self.assertEqual(images[name], self.azure.images[app])

    def test_unhealthy_host_stops_before_worker_changes(self):
        self.azure.unhealthy = {'ca-id-host-dev'}
        code, output = self.run_tool('apps')
        self.assertEqual(1, code)
        self.assertIn('The new host did not become healthy', output)
        self.assertNotIn('ca-id-worker-dev', self.azure.images)

    def test_old_revision_is_not_mistaken_for_the_new_one(self):
        self.azure.stale_answers = 3
        self.assertEqual(0, self.run_tool('apps')[0])
        self.azure.images.clear()
        self.azure.stale_answers = 10**6
        self.assertEqual(1, self.run_tool('apps')[0])

    def test_release_needs_a_running_database_and_a_finished_first_deployment(self):
        self.azure.database = 'Stopped'
        self.assertIn('PostgreSQL is "Stopped"', self.run_tool('migrate')[1])
        self.azure.database = 'Ready'
        self.azure.names.remove('ca-id-worker-dev')
        code, output = self.run_tool('check')
        self.assertEqual(1, code)
        self.assertIn('Not in Azure yet: ca-id-worker-dev', output)
        self.assertEqual([], self.azure.changes)

    def test_only_our_images_pinned_by_digest_are_accepted(self):
        for wrong in ('ghcr.io/someone/sankrav-identity-host@sha256:' + 'a' * 64, NEW['worker'], NEW['host'][:-1], NEW['host'] + '\n'):
            code, output = self.run_tool('apps', {**NEW, 'host': wrong})
            self.assertEqual(1, code)
            self.assertIn('host image', output)
        self.assertEqual({}, self.azure.images)

    def test_azure_messages_are_reduced_to_their_code(self):
        self.azure.answer = lambda *_: RuntimeError('(AuthorizationFailed) person@example.com lacks access to /subscriptions/123')
        code, output = self.run_tool('check')
        self.assertEqual(1, code)
        self.assertIn('AuthorizationFailed', output)
        self.assertNotIn('person@example.com', output)
        self.assertNotIn('123', output)

    def test_names_match_the_azure_definitions(self):
        settings = (DEV / 'settings.tf').read_text()
        jobs = (azure_release.MIGRATE_JOB, azure_release.SWITCHES_JOB)
        for name in (*azure_release.APPS.values(), *azure_release.OPTIONAL_APPS.values(), *jobs):
            self.assertIn(f'"{name}"', settings)
        variables = (DEV / 'variables.tf').read_text()
        self.assertIn(f'"{azure_release.GROUP}"', variables)
        self.assertIn(f'"{azure_release.SERVER}"', variables)


if __name__ == '__main__':
    unittest.main()
