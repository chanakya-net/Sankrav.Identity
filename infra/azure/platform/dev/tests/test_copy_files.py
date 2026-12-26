"""Tests for copy-files.py: python3 -m unittest discover -s infra/azure/platform/dev/tests"""
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest

SCRIPT = Path(__file__).parents[1] / 'vm' / 'copy-files.py'


class CopyFilesTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.source = Path(folder.name) / 'product'
        self.target = Path(folder.name) / 'copy'

    def add_file(self, name, text='content'):
        path = self.source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def add_export(self, age, name='definitions.json', text='content'):
        exported = (datetime.now(timezone.utc) - age).strftime('%Y%m%dT%H%M%SZ')
        self.add_file(f'rabbitmq/backup/{exported}/{name}', text)
        return f'rabbitmq/backup/{exported}'

    def run_script(self, *apps, search_path=os.environ['PATH']):
        script = SCRIPT.read_text().replace('PAUSE_SECONDS = 5', 'PAUSE_SECONDS = 0')
        return subprocess.run(
            [sys.executable, '-I', '-c', script, self.source, self.target, *apps],
            capture_output=True,
            text=True,
            check=False,
            env={**os.environ, 'PATH': search_path})

    def add_copy_command_that_changes(self, path):
        """Returns a search path whose cp adds to the file after each copy, so the change always falls within the attempt."""
        folder = self.source.parent / 'commands'
        folder.mkdir()
        command = folder / 'cp'
        command.write_text(f'#!/bin/sh\n{shutil.which("cp")} "$@" && echo changed >> {shlex.quote(str(path))}\n')
        command.chmod(0o700)
        return f'{folder}{os.pathsep}{os.environ["PATH"]}'

    def assert_refused(self, reason, *apps):
        result = self.run_script(*apps)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(reason, result.stderr)

    def copied_files(self):
        return sorted(str(path.relative_to(self.target)) for path in self.target.rglob('*') if path.is_file())

    def test_copies_ordinary_files_with_their_permissions(self):
        self.add_file('web/keys/key.xml').chmod(0o600)
        self.assertEqual(self.run_script('web:live').returncode, 0)
        copy = self.target / 'web/keys/key.xml'
        self.assertEqual((copy.read_text(), copy.stat().st_mode & 0o777), ('content', 0o600))

    def test_copies_a_database_while_an_app_writes_to_it(self):
        path = self.source / 'agent/registry.sqlite3'
        path.parent.mkdir(parents=True)
        ready, stop = threading.Event(), threading.Event()

        def write():
            app = sqlite3.connect(path)
            app.execute('PRAGMA journal_mode=WAL')
            app.execute('CREATE TABLE pairs (a INTEGER, b INTEGER)')
            number = 0
            while not stop.is_set():
                # Both rows or neither, so an incomplete copy would have an odd number of them.
                with app:
                    app.execute('INSERT INTO pairs VALUES (?, 1)', (number,))
                    app.execute('INSERT INTO pairs VALUES (?, 2)', (number,))
                number += 1
                ready.set()
                time.sleep(0.001)
            app.close()

        writer = threading.Thread(target=write)
        writer.start()
        ready.wait()
        result = self.run_script('agent:live')
        stop.set()
        writer.join()
        self.assertEqual(result.returncode, 0, result.stderr)
        copy = sqlite3.connect(self.target / 'agent/registry.sqlite3')
        self.addCleanup(copy.close)
        rows = copy.execute('SELECT count(*) FROM pairs').fetchone()[0]
        self.assertGreater(rows, 0)
        self.assertEqual(rows % 2, 0)

    def test_copies_a_closed_database_that_cannot_be_opened_without_writing(self):
        path = self.source / 'agent/registry.sqlite3'
        path.parent.mkdir(parents=True)
        app = sqlite3.connect(path)
        app.execute('PRAGMA journal_mode=WAL')
        app.execute('CREATE TABLE numbers (value INTEGER)')
        app.close()
        path.parent.chmod(0o500)
        self.addCleanup(path.parent.chmod, 0o700)
        result = self.run_script('agent:live')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.copied_files(), ['agent/registry.sqlite3'])

    def test_refuses_a_missing_app(self):
        self.add_file('web/file')
        self.assert_refused('missing or a link', 'web:live', 'agent:live')

    def test_refuses_a_link_instead_of_an_app(self):
        self.add_file('web/file')
        (self.source / 'agent').symlink_to(self.source / 'web')
        self.assert_refused('missing or a link', 'agent:live')

    def test_copies_only_the_newest_complete_export(self):
        self.add_file('rabbitmq/mnesia/messages')
        self.add_export(timedelta(hours=25))
        newest = self.add_export(timedelta(hours=1))
        self.add_file('rabbitmq/backup/unfinished/definitions.json')
        self.assertEqual(self.run_script('rabbitmq:export').returncode, 0)
        self.assertEqual(self.copied_files(), [f'{newest}/definitions.json'])

    def test_refuses_exports_that_prove_nothing(self):
        (self.source / 'rabbitmq').mkdir(parents=True)
        self.assert_refused('missing or a link', 'rabbitmq:export')
        self.add_file('rabbitmq/backup/unfinished/definitions.json')
        self.assert_refused('no complete export', 'rabbitmq:export')
        self.add_export(timedelta(hours=27))
        self.assert_refused('no export from the last day', 'rabbitmq:export')
        self.add_export(timedelta(hours=1), text='')
        self.assert_refused('is empty', 'rabbitmq:export')

    def test_refuses_a_link_instead_of_the_exports(self):
        self.add_export(timedelta(hours=1))
        (self.source / 'agent').mkdir()
        (self.source / 'agent/backup').symlink_to(self.source / 'rabbitmq/backup')
        self.assert_refused('missing or a link', 'agent:export')

    def test_a_folder_named_backup_hides_nothing_of_an_ordinary_app(self):
        self.add_file('web/backup/file')
        self.add_file('web/ledger')
        self.assertEqual(self.run_script('web:live').returncode, 0)
        self.assertEqual(self.copied_files(), ['web/backup/file', 'web/ledger'])

    def test_refuses_files_that_never_stop_changing(self):
        path = self.add_file('web/busy', '')
        result = self.run_script('web:live', search_path=self.add_copy_command_that_changes(path))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('kept changing', result.stderr)
        self.assertEqual(path.read_text(), 'changed\n' * 5)

    def test_does_not_open_a_database_through_a_link(self):
        outside = self.source.parent / 'cluster.db'
        database = sqlite3.connect(outside)
        database.execute('CREATE TABLE secrets (value TEXT)')
        database.close()
        self.add_file('web/file')
        (self.source / 'web/link').symlink_to(outside)
        self.assertEqual(self.run_script('web:live').returncode, 0)
        self.assertTrue((self.target / 'web/link').is_symlink())


if __name__ == '__main__':
    unittest.main()
