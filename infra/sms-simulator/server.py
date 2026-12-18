#!/usr/bin/env python3
"""Lightweight local/test SMS simulator for Sankrav.Identity Compose stack."""
from collections import deque
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import time

MESSAGES = deque(maxlen=200)


class SmsHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(200, {"status": "ok"})
            return
        if self.path == "/messages":
            self._send_json(200, list(MESSAGES))
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if self.path != "/sms":
            self._send_json(404, {"error": "not_found"})
            return
        body = self._read_body()
        payload = json.loads(body.decode("utf-8"))
        MESSAGES.append({
            "recipient": payload.get("recipient") or payload.get("Recipient", ""),
            "body": payload.get("body") or payload.get("Body", ""),
            "correlationId": payload.get("correlationId") or payload.get("CorrelationId", ""),
            "receivedAtUtc": time.time(),
        })
        self._send_json(202, {"accepted": True})

    def _read_body(self) -> bytes:
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            chunks = bytearray()
            while True:
                line = self.rfile.readline().strip()
                if not line:
                    break
                size = int(line.split(b";", 1)[0], 16)
                if size == 0:
                    self.rfile.readline()
                    break
                chunks.extend(self.rfile.read(size))
                self.rfile.readline()
                if len(chunks) > 16384:
                    break
            return bytes(chunks)
        length = int(self.headers.get("Content-Length", "0"))
        return self.rfile.read(min(length, 16384))

    def _send_json(self, status: int, data: object) -> None:
        raw = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args: object) -> None:
        return


if __name__ == "__main__":
    port = int(os.environ.get("SMS_SIM_PORT", "8090"))
    HTTPServer(("0.0.0.0", port), SmsHandler).serve_forever()
