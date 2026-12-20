import unittest
from audit_checkpoint import checkpoint


class CheckpointTests(unittest.TestCase):
    def test_extension_and_corruption(self):
        key = bytes(range(32))
        rows = [f'{position}\t{"ab"*32}\t0' for position in (1, 2, 4)]
        prior = checkpoint(rows, 'test', key)
        self.assertEqual(4, checkpoint(rows + ['6 ' + 'cd'*32 + ' 1'], 'test', key, prior)['anchor']['rows'])
        for invalid in (rows[:-1], rows[::-1], rows[1:], rows + rows, [rows[0].replace('ab', 'ca'), *rows[1:]]):
            with self.assertRaises(ValueError):
                checkpoint(invalid, 'test', key, prior)
        for environment, secret in [('prod', key), ('test', key[::-1])]:
            with self.assertRaises(ValueError):
                checkpoint(rows, environment, secret, prior)
