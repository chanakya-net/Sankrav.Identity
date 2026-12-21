"""Exercise the Desktop reviewer with synthetic requests and disposable loopback TLS."""
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
from pathlib import Path
import runpy
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch


reviewer = runpy.run_path(str(Path(__file__).parents[1] / 'dev/review-server.py'))
request_id = "11111111-1111-4111-8111-111111111111"
item = {
    "id": request_id, "workload": "demo", "environment": "local", "owner": "Example",
    "publicOrigin": "https://demo.sankrav.test", "receiverOrigin": "https://private.sankrav.test",
    "certificate": "A" * 64, "seen": True,
}
addresses = {"publicAddresses": ["172.28.81.2"], "approvedAddresses": ["172.28.82.2"]}


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.directory = Mock()
        self.directory.request.return_value = addresses
        self.ui = reviewer["Interface"](False)

    def run_review(self, entries, row=item):
        with patch('builtins.input', side_effect=entries), redirect_stdout(io.StringIO()):
            reviewer["review"](self.directory, self.ui, [row])

    def test_approval_is_bound_to_preview_and_evidence(self):
        self.run_review(["1", "2", "2", "ticket_10", "1"])
        self.directory.request.assert_called_with(request_id, {"approve": True, "evidence": "ticket_10", **addresses})

    def test_rejection_drops_preview_data(self):
        self.run_review(["1", "2", "1", "ticket_10", "1"])
        self.directory.request.assert_called_with(request_id, {
            "approve": False, "evidence": "ticket_10", "publicAddresses": [], "approvedAddresses": [],
        })

    def test_unseen_cannot_approve(self):
        with self.assertRaises(reviewer["Cancelled"]):
            self.run_review(["1", "2"], {**item, "seen": False})
        self.directory.request.assert_not_called()

    def test_incomplete_consent_never_posts(self):
        for index in range(5):
            entries = ["1", "2", "2", "evidence", "1"]
            entries[index] = ""
            self.directory.reset_mock()
            with self.assertRaises(reviewer["Cancelled"]):
                self.run_review(entries)
            for call in self.directory.request.call_args_list:
                self.assertEqual(call.args, (request_id,))

    def test_no_secrets_as_evidence(self):
        with self.assertRaises(reviewer["ReviewError"]):
            self.run_review(["1", "1", "https://example.test/#secret"])
        self.directory.request.assert_not_called()

    def test_malformed_details_abort(self):
        for bad in ({"workload": "demo\x1eapprove"}, {"certificate": "A" * 63}, {"id": "../other"}):
            with self.assertRaises((reviewer["ReviewError"], ValueError)):
                self.run_review([], {**item, **bad})
        self.directory.request.assert_not_called()

    def test_mac_dialog_cancellation_and_untrusted_text(self):
        ui = reviewer["Interface"](True)
        with patch("subprocess.run") as run:
            run.return_value.stdout = ""
            with self.assertRaises(reviewer["Cancelled"]):
                ui.choose("untrusted title", ["Reject", "Verified"], decision=True)
            self.assertNotIn("untrusted title", str(run.call_args.args))
            self.assertIn("untrusted title", run.call_args.kwargs["input"])


class Endpoint(BaseHTTPRequestHandler):
    def handle(self):
        try:
            super().handle()
        except ConnectionResetError:
            # A rejected leaf closes the connection before sending the HTTP headers.
            pass

    def do_GET(self):
        self.server.calls.append((self.path, self.connection.getpeercert(binary_form=True)))
        self.send_response(self.server.status)
        self.end_headers()
        self.wfile.write(json.dumps(self.server.payload).encode())

    def do_POST(self):
        self.server.calls.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass


@unittest.skipUnless(shutil.which("openssl"), "Requires OpenSSL")
class LoopbackTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in ("tls", "directory"):
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", name + ".key",
                "-out", name + ".pem", "-days", "1", "-subj", f"/CN={name}",
                "-addext", "subjectAltName=IP:127.0.0.1",
            ], cwd=self.root, check=True, capture_output=True)
        shutil.copyfile(self.root / "tls.pem", self.root / "ca.pem")
        self.server = HTTPServer(("127.0.0.1", 0), Endpoint)
        self.addCleanup(self.server.server_close)
        self.server.calls = []
        self.server.status = 200
        self.server.payload = [item]
        (self.root / "compose.env").write_text(f"GUIDED_BINDING={self.server.server_port}\n")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(self.root / "tls.pem", self.root / "tls.key")
        tls.load_verify_locations(cafile=str(self.root / "directory.pem"))
        tls.verify_mode = ssl.CERT_REQUIRED
        self.server.socket = tls.wrap_socket(self.server.socket, server_side=True)
        thread = threading.Thread(target=self.server.serve_forever, args=(0.02,))
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)

    def test_check_is_read_only_and_sends_directory_certificate(self):
        output = io.StringIO()
        with patch.object(sys, "argv", ["review-server.py", str(self.root), "--check"]), redirect_stdout(output):
            self.assertEqual(reviewer["main"](), 0)
        self.assertEqual(output.getvalue(), "1 pending server requests\n")
        cert = ssl.PEM_cert_to_DER_cert((self.root / "directory.pem").read_text())
        self.assertEqual(self.server.calls, [("/directory/requests", cert)])

    def test_unexpected_leaf_stops_before_request(self):
        shutil.copyfile(self.root / "directory.pem", self.root / "tls.pem")
        with self.assertRaisesRegex(reviewer["ReviewError"], "Unexpected"):
            reviewer["Directory"](self.root).request()
        self.assertFalse(self.server.calls)

    def test_post_sends_only_reviewed_addresses_and_request(self):
        self.server.payload = addresses
        directory = reviewer["Directory"](self.root)
        with patch("builtins.input", side_effect=["1", "2", "2", "owner-10", "1"]), redirect_stdout(io.StringIO()):
            reviewer["review"](directory, reviewer["Interface"](False), [item])
        self.assertEqual(len(self.server.calls), 2)
        self.assertEqual(self.server.calls[1], (
            "/directory/requests/" + request_id, {"approve": True, "evidence": "owner-10", **addresses},
        ))

    def test_renewal_blockers_explain_what_to_fix(self):
        self.server.status = 422
        for field, message in [("expiry", "rotate"), ("addresses", "network owner")]:
            self.server.payload = {"field": field}
            with self.assertRaisesRegex(reviewer["ReviewError"], message):
                reviewer["Directory"](self.root).request(request_id)

    def test_server_errors_sanitized_and_redirects_refused(self):
        client = reviewer["Directory"](self.root)
        for status in [302, 401, 403, 409, 422, 500]:
            self.server.status = status
            self.server.payload = {"field": "dns", "detail": "sensitive"}
            with self.assertRaises(reviewer["ReviewError"]) as result:
                client.request(request_id)
            self.assertNotIn("sensitive", str(result.exception))
            if status == 422:
                self.assertIn("DNS", str(result.exception))
        self.assertEqual(len(self.server.calls), 6)
