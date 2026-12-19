"""Offline failure-path checks. No Compose or network calls."""
import runpy
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch


class StackCleanupTests(unittest.TestCase):
    def test_timeout_during_cleanup_preserves_original_database_failure(self):
        primary = subprocess.CalledProcessError(1, "insert")
        cleanup = subprocess.TimeoutExpired("delete", 15)
        replies = ["200", "404", "404", "404", "404", "401", primary, cleanup]
        with patch("subprocess.check_output", side_effect=replies) as command, patch("builtins.print") as log:
            with self.assertRaises(subprocess.CalledProcessError) as failure:
                runpy.run_path(str(Path(__file__).with_name("verify-stack.py")), run_name="__main__")
        self.assertIs(primary, failure.exception)
        self.assertIn("Cleanup failed", log.call_args.args[0])
        for call in command.call_args_list[:6]:
            self.assertEqual(15, call.kwargs["timeout"])
            args = call.args[0]
            self.assertIn("--show-error", args)
            self.assertEqual("10", args[args.index("--max-time") + 1])
        insert, delete = command.call_args_list[-2:]
        self.assertEqual(15, insert.kwargs["timeout"])
        self.assertEqual(15, delete.kwargs["timeout"])
        tag = delete.kwargs["input"].split("correlation_id=")[1]
        self.assertIn(tag, insert.kwargs["input"])

    def test_cleanup_failure_after_success_is_fatal(self):
        cleanup = subprocess.TimeoutExpired("delete", 15)
        replies = ["200", "404", "404", "404", "404", "401", "", "2|3", cleanup]
        with patch("subprocess.check_output", side_effect=replies), patch("uuid.uuid4") as uid, \
                patch("urllib.request.urlopen"), patch("json.load") as read:
            uid.return_value.hex = "fixture"
            read.side_effect = [{"messages": [{"Subject": "fixture"}]}, [{"body": "fixture", "recipient": "+12025550123"}]]
            with self.assertRaises(subprocess.TimeoutExpired) as failure:
                runpy.run_path(str(Path(__file__).with_name("verify-stack.py")), run_name="__main__")
        self.assertIs(cleanup, failure.exception)
