import contextlib
import io
import subprocess
import unittest
from unittest import mock

import create_admin_users as tool

PASSWORDS = ['first long password', 'second long password']


class CreateAdminUsersTests(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self.answers = {}
        self.output = io.StringIO()

    def send(self, sql):
        self.sent.append(sql)
        code, text = next((answer for part, answer in self.answers.items() if part in sql), (0, 'empty'))
        return subprocess.CompletedProcess([], code, text, '')

    def run_tool(self, typed, hidden, arguments=(), terminal=True):
        typed, hidden = iter(typed), iter(hidden)

        def answer(_):
            value = next(typed)
            if value != 'CODE':
                return value
            key = self.output.getvalue().rsplit('Setup key:', 1)[1].split('\n')[0].replace(' ', '')
            return tool.code_at(key, 1_000_000)

        with (
            mock.patch('builtins.input', answer),
            mock.patch('getpass.getpass', lambda _: next(hidden)),
            mock.patch('time.time', lambda: 30_000_010),
            mock.patch('sys.stdin') as stdin,
            contextlib.redirect_stdout(self.output),
            contextlib.redirect_stderr(self.output),
        ):
            stdin.isatty.return_value = terminal
            return tool.main(list(arguments), lambda: self.send)

    def test_both_users_are_saved_without_their_passwords(self):
        code = self.run_tool(['asha', 'CODE', 'ravi', 'CODE'], [password for password in PASSWORDS for _ in range(2)])
        self.assertEqual(0, code)
        _, _, users, cleanup = self.sent
        self.assertIn("'asha'", users)
        self.assertIn("'ravi'", users)
        self.assertIn('REVOKE identity_deployer', cleanup)
        for password in PASSWORDS:
            self.assertNotIn(password, ''.join(self.sent) + self.output.getvalue())

    def test_mistakes_are_asked_for_again(self):
        typed = ['a', 'asha', '000000', 'CODE', 'asha', 'ravi', 'CODE']
        hidden = ['short', PASSWORDS[0], 'different password', PASSWORDS[0], PASSWORDS[0], PASSWORDS[1], PASSWORDS[1]]
        self.assertEqual(0, self.run_tool(typed, hidden))
        for message in ('Use 3 to 50', 'Use 12 to 256', 'passwords differ', 'does not match', 'already has that name'):
            self.assertIn(message, self.output.getvalue())

    def test_nothing_is_asked_when_the_tables_are_missing(self):
        self.answers = {'to_regclass': (0, 'missing')}
        self.assertEqual(1, self.run_tool([], []))
        self.assertIn('Run the migration job first', self.output.getvalue())

    def test_existing_users_are_never_replaced(self):
        self.answers = {'to_regclass': (0, 'used')}
        self.assertEqual(1, self.run_tool([], []))
        self.assertIn('already has users', self.output.getvalue())

    def test_temporary_permission_is_removed_after_a_refusal(self):
        self.answers = {'INSERT INTO': (3, '')}
        code = self.run_tool(['asha', 'CODE', 'ravi', 'CODE'], [password for password in PASSWORDS for _ in range(2)])
        self.assertEqual(1, code)
        self.assertIn('neither was created', self.output.getvalue())
        self.assertIn('REVOKE identity_deployer', self.sent[-1])

    def test_check_saves_nothing(self):
        code = self.run_tool(['asha', 'CODE', 'ravi', 'CODE'], [password for password in PASSWORDS for _ in range(2)], ['--check'])
        self.assertEqual(0, code)
        self.assertEqual([], self.sent)

    def test_passwords_cannot_be_piped_in(self):
        with self.assertRaises(SystemExit):
            self.run_tool([], [], terminal=False)

    def test_guest_administrator_uses_the_name_the_database_knows(self):
        answers = {'signed-in-user': 'person-2', 'microsoft-entra-admin': 'person-1\tother\nperson-2\tguest#EXT#@example.test'}
        with mock.patch.object(tool, 'az', lambda *arguments: next(text for part, text in answers.items() if part in arguments)):
            self.assertEqual('guest#EXT#@example.test', tool.administrator())
            answers['signed-in-user'] = 'person-3'
            with self.assertRaises(tool.SetupError):
                tool.administrator()

    def test_code_matches_the_published_example(self):
        # RFC 6238, SHA-1, 59 seconds after the start: 94287082. An app shows the last six digits.
        self.assertEqual('287082', tool.code_at('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 1))


if __name__ == '__main__':
    unittest.main()
