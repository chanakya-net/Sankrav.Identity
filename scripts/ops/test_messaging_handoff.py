"""Local-only invitation secret handoff. All input data and paths are synthetic."""
import os
from pathlib import Path
import runpy
import tempfile
import unittest


upgrade = runpy.run_path(str(Path(__file__).parents[1] / 'dev/prepare-messaging.py'))['upgrade']


class MessagingHandoffTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.existing = Path(self.temp.name) / 'identity'
        self.prepared = self.existing.parent / 'candidate'
        for folder in (self.existing, self.prepared):
            folder.mkdir()
            (folder / 'ca.pem').write_text('ca')
            (folder / 'identity--product-signal--messages-sim').write_text('matching')
        self.secret = 'identity--product-invitation--messages-sim-web-local'
        (self.prepared / self.secret).write_text('synthetic invitation key')
        (self.existing / 'tls.key').write_text('preserve')
        self.existing.chmod(0o555)
        self.addCleanup(os.chmod, self.existing, 0o700)

    def test_upgrade_preserves_leaf_and_adds_only_one_read_only_credential(self):
        for _ in range(2):
            upgrade(self.existing, self.prepared, self.secret)
            self.assertEqual((self.existing / 'tls.key').read_text(), 'preserve')
            self.assertEqual((self.existing / self.secret).read_text(), 'synthetic invitation key')
            self.assertEqual((self.existing / self.secret).stat().st_mode & 0o777, 0o444)
            self.assertEqual(self.existing.stat().st_mode & 0o777, 0o555)

    def test_upgrade_rejects_mismatched_stack(self):
        (self.prepared / 'ca.pem').write_text('other')
        with self.assertRaises(ValueError):
            upgrade(self.existing, self.prepared, self.secret)
        self.assertFalse((self.existing / self.secret).exists())
        self.assertEqual(self.existing.stat().st_mode & 0o777, 0o555)
