"""Synthetic cryptographic fixtures and Docker lifecycle checks. Never connect to a workstation daemon."""
from contextlib import ExitStack
import importlib.util
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("local_rehearsal", Path(__file__).with_name("local_rehearsal.py"))
rehearsal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rehearsal)


class RehearsalTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.secret = secrets.token_hex(24)

    def test_reject_invalid_inputs_before_invoking_docker(self):
        with patch.object(rehearsal, "_docker") as docker:
            with self.assertRaises(ValueError):
                rehearsal.backup("external", self.folder, self.secret)
            with self.assertRaises(ValueError):
                rehearsal.restore("guided-local", self.folder, self.secret, self.secret)
            with self.assertRaises(ValueError):
                rehearsal.backup("guided-local", self.folder, "too short")
            link = self.folder / "linked"
            link.symlink_to(self.folder)
            with self.assertRaises(ValueError):
                rehearsal.rollback("guided-lab", link)
            self.folder.chmod(0o755)
            with self.assertRaises(ValueError):
                rehearsal.backup("guided-local", self.folder, self.secret)
            docker.assert_not_called()

    def test_requires_local_containers_and_exact_role_count(self):
        cid = b"0" * 64 + b"\n"
        with patch.object(rehearsal, "_docker", side_effect=[cid, cid, b"Production\n"]):
            with self.assertRaisesRegex(ValueError, "Local installation"):
                rehearsal._installation("guided-local")
        with patch.object(rehearsal, "_docker", return_value=cid + cid):
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                rehearsal._installation("sankrav-identity")

    def test_failed_start_removes_only_newly_created_id(self):
        trial = "a" * 64
        with patch.object(rehearsal, "_docker", side_effect=[trial.encode(), RuntimeError(), b""]) as docker:
            with self.assertRaises(RuntimeError), ExitStack() as stack:
                rehearsal._start(stack, "isolated", "example", [])
            docker.assert_called_with("rm", "-f", "-v", trial)
        with patch.object(rehearsal, "_docker", side_effect=RuntimeError()) as docker:
            with self.assertRaises(RuntimeError), ExitStack() as stack:
                rehearsal._start(stack, "isolated", "example", [])
            self.assertEqual(docker.call_count, 1)

    @unittest.skipUnless(shutil.which("openssl"), "Requires OpenSSL")
    def test_real_backup_script_authenticates_ciphertext_without_docker(self):
        fake = self.folder / "docker"
        fake.write_text("#!/bin/sh\necho 'synthetic fixture only'\n")
        fake.chmod(0o700)
        with patch.dict(os.environ, {"PATH": str(self.folder) + os.pathsep + os.environ["PATH"]}):
            path = rehearsal._backup("isolated", self.folder, self.secret)
        self.assertFalse(path.stat().st_mode & 0o077)
        self.assertNotIn(b"synthetic fixture", path.read_bytes())
        path.write_bytes(path.read_bytes() + b"tampered")
        with patch.object(subprocess, "Popen") as process:
            with self.assertRaisesRegex(ValueError, "integrity"):
                rehearsal._import("isolated", path, self.secret)
            process.assert_not_called()

    @unittest.skipUnless(shutil.which("openssl"), "Requires OpenSSL")
    def test_key_recovery_requires_independent_password_and_intact_archive(self):
        data = secrets.token_bytes(32)
        encrypted = rehearsal._seal(self.secret, data)
        self.assertEqual(rehearsal._unseal(self.secret, encrypted), data)
        with self.assertRaisesRegex(ValueError, "integrity"):
            rehearsal._unseal(self.secret, encrypted[:-1])
        with self.assertRaisesRegex(ValueError, "integrity"):
            rehearsal._unseal(secrets.token_hex(24), encrypted)
