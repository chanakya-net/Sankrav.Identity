"""Tests for copy-files.py: python3 -m unittest discover -s infra/azure/platform/dev/tests"""
import os
from pathlib import Path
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
        self.source = Path(folder.name) / 'products'
        self.target = Path(folder.name) / 'copy'

    def add_file(self, name, text='content'):
        path = self.source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def run_script(self):
        return subprocess.run(
            [sys.executable, '-I', SCRIPT, self.source, self.target], capture_output=True, text=True, check=False)

    def test_copies_ordinary_files_with_their_permissions(self):
        self.add_file('garage/web/keys/key.xml').chmod(0o600)
        self.assertEqual(self.run_script().returncode, 0)
        copy = self.target / 'garage/web/keys/key.xml'
        self.assertEqual((copy.read_text(), copy.stat().st_mode & 0o777), ('content', 0o600))

    def test_copies_a_database_while_an_app_writes_to_it(self):
        path = self.source / 'broker/agent/registry.sqlite3'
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
        result = self.run_script()
        stop.set()
        writer.join()
        self.assertEqual(result.returncode, 0, result.stderr)
        copy = sqlite3.connect(self.target / 'broker/agent/registry.sqlite3')
        self.addCleanup(copy.close)
        rows = copy.execute('SELECT count(*) FROM pairs').fetchone()[0]
        self.assertGreater(rows, 0)
        self.assertEqual(rows % 2, 0)

    def test_copies_only_the_export_of_an_app_that_makes_one(self):
        self.add_file('broker/rabbitmq/backup/definitions.json')
        self.add_file('broker/rabbitmq/mnesia/messages')
        self.assertEqual(self.run_script().returncode, 0)
        files = [str(path.relative_to(self.target)) for path in self.target.rglob('*') if path.is_file()]
        self.assertEqual(files, ['broker/rabbitmq/backup/definitions.json'])

    def test_refuses_an_old_export(self):
        path = self.add_file('broker/rabbitmq/backup/definitions.json')
        two_days_ago = time.time() - 48 * 3600
        os.utime(path, (two_days_ago, two_days_ago))
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('no export from the last day', result.stderr)

    def test_refuses_files_that_never_stop_changing(self):
        path = self.add_file('shop/web/busy')
        stop = threading.Event()

        def write():
            while not stop.is_set():
                path.write_text(str(time.monotonic_ns()))

        writer = threading.Thread(target=write)
        writer.start()
        script = SCRIPT.read_text().replace('PAUSE_SECONDS = 5', 'PAUSE_SECONDS = 0')
        result = subprocess.run(
            [sys.executable, '-I', '-c', script, self.source, self.target], capture_output=True, text=True, check=False)
        stop.set()
        writer.join()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('kept changing', result.stderr)

    def test_does_not_open_a_database_through_a_link(self):
        outside = Path(self.source.parent) / 'cluster.db'
        database = sqlite3.connect(outside)
        database.execute('CREATE TABLE secrets (value TEXT)')
        database.close()
        self.add_file('shop/web/file')
        (self.source / 'shop/web/link').symlink_to(outside)
        self.assertEqual(self.run_script().returncode, 0)
        self.assertTrue((self.target / 'shop/web/link').is_symlink())


if __name__ == '__main__':
    unittest.main()
