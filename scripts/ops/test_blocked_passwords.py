import hashlib
import unittest

import blocked_passwords


def digest(password):
    return hashlib.sha256(password.encode()).hexdigest().upper()


class BlockedPasswordTests(unittest.TestCase):
    def test_short_blank_and_repeated_lines_are_left_out(self):
        source = 'password123\nshort\n\npässword\npassword123\n'.encode()
        self.assertEqual(sorted([digest('password123'), digest('pässword')]), blocked_passwords.digests(source))

    def test_shipped_list_has_the_format_and_size_host_accepts(self):
        content = blocked_passwords.TARGET.read_bytes()
        lines = content.decode('ascii').splitlines()
        self.assertLessEqual(len(content), 6_500_000)
        self.assertGreater(len(lines), 40_000)
        self.assertEqual(sorted(set(lines)), lines)
        for line in lines:
            self.assertRegex(line, r'\A[0-9A-F]{64}\Z')


if __name__ == '__main__':
    unittest.main()
