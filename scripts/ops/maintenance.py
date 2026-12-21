#!/usr/bin/env python3
"""Serve one short-lived, workstation-authorized Angular maintenance session on private loopback."""
import argparse
import fcntl
import http.server
import json
import mimetypes
import os
from pathlib import Path
import secrets
import sys
import threading
import time
import uuid
import webbrowser

sys.path.insert(0, str(Path(__file__).resolve().parent))
from local_platform import Installation, REPO, PROJECTS, require
from local_tasks import TASKS, perform, validate

ASSETS = REPO / 'src/frontend/identity-admin/dist/browser'


class Session:
    def __init__(self, app, assets):
        self.app = app
        self.assets = assets.resolve(strict=True)
        require((self.assets/'index.html').is_file(), 'Build the Angular client first.')
        self.launch = secrets.token_urlsafe(32)
        self.bearer = ''
        self.start = self.last = time.monotonic()
        self.stopped = False
        self.lock = threading.Lock()
        self.used = set()

    def expired(self):
        now = time.monotonic()
        return self.stopped or now-self.start >= 3600 or now-self.last >= (900 if self.bearer else 90)

    def execute(self, header, command):
        if not self.lock.acquire(blocking=False):
            return 409, dict(message='Another maintenance task is running.')
        try:
            token = self.bearer or self.launch
            if self.expired() or not header.isascii() or not secrets.compare_digest(header, 'Bearer '+token):
                return 401, dict(message='Open a new maintenance session.')
            action = command.get('action')
            if not self.bearer:
                if action != 'inventory':
                    return 403, dict(message='Open the maintenance page first.')
                self.bearer = secrets.token_urlsafe(32)
                self.launch = ''
                self.last = time.monotonic()
                return 200, dict(project=self.app.project, operations=TASKS, session=self.bearer)
            if action == 'exit':
                self.stopped = True
                return 200, dict(message='Session closed.')
            try:
                operation = uuid.UUID(command['operationId'])
                validate(command)
            except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
                return 400, dict(message='Check the required fields, file contents, passphrases and confirmation.')
            if operation in self.used:
                return 409, dict(message='This request has already been received. Check its result before repeating it.')
            self.used.add(operation)
            self.last = time.monotonic()
            try:
                with (self.app.files/'operation.lock').open('a') as lock:
                    try:
                        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    except BlockingIOError:
                        return 409, dict(message='Another maintenance task is running.')
                    result = perform(self.app,command)
            except Exception:
                # Never return subprocess output, credentials, user data, SQL or stack traces.
                return 503, dict(message='Could not confirm the operation. Check your inputs, the selected installation '
                                'and service status before retrying. For new keys use an unused ID.')
            finally:
                self.last = time.monotonic()
            return 200, result
        finally:
            self.lock.release()


class Handler(http.server.BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def log_message(self,*args):
        pass

    def respond(self, code, data, content='application/json', nonce=''):
        if not isinstance(data, bytes):
            data=json.dumps(data).encode()
        self.send_response(code)
        self.send_header('Content-Type',content)
        self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Cross-Origin-Resource-Policy','same-origin')
        self.send_header('Content-Security-Policy',
                         "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; "
                         "form-action 'self'; worker-src 'none'; img-src 'self' data:; "
                         f"style-src 'self' 'nonce-{nonce}'; script-src 'self' 'nonce-{nonce}'")
        self.end_headers()
        self.wfile.write(data)

    def correct_host(self):
        return self.headers.get_all('Host')==[self.server.address]

    def do_GET(self):
        if not self.correct_host() or self.server.session.expired():
            return self.respond(403,{})
        root = self.server.session.assets
        name = self.path.partition('?')[0]
        if name in ('/','/index.html'):
            page = (root/'index.html').read_text()
            nonce = secrets.token_urlsafe(20)
            page = page.replace('<identity-admin ', '<identity-admin data-maintenance ').replace('__CSP_NONCE__',nonce)
            return self.respond(200,page.encode(),'text/html; charset=utf-8',nonce)
        path = (root/name.lstrip('/')).resolve()
        if not path.is_relative_to(root) or not path.is_file() or path.suffix not in {
                '.js','.css','.woff2','.woff','.svg','.png','.ico','.webmanifest'}:
            return self.respond(404,{})
        return self.respond(200,path.read_bytes(),mimetypes.guess_type(str(path))[0] or 'application/octet-stream')

    def do_POST(self):
        if (not self.correct_host() or self.path != '/maintenance'
                or self.headers.get_all('Origin')!=['http://'+self.server.address]
                or self.headers.get_content_type()!='application/json' or self.headers.get('Transfer-Encoding')
                or len(self.headers.get_all('Content-Length',[]))!=1 or len(self.headers.get_all('Authorization',[]))!=1):
            return self.respond(403,{})
        try:
            size=int(self.headers['Content-Length'])
            require(0<size<=65536, 'Invalid size.')
            command=json.loads(self.rfile.read(size))
            require(isinstance(command,dict), 'Invalid payload.')
        except (ValueError, RecursionError):
            return self.respond(400,{})
        code,body=self.server.session.execute(self.headers['Authorization'],command)
        self.respond(code,body)


class Console(http.server.ThreadingHTTPServer):
    def __init__(self,session):
        super().__init__(('127.0.0.1',0),Handler)
        self.address=f'127.0.0.1:{self.server_port}'
        self.session=session
        self.timeout=1

    def handle_error(self,*args):
        # A closed browser must never leak a request into console diagnostics.
        pass


def serve(app,assets):
    session=Session(app,assets)
    with Console(session) as server:
        # A private, transient redirect avoids putting the bearer token in OS command arguments.
        link=app.files/('open-'+secrets.token_hex(12)+'.html')
        url=f'http://{server.address}/#{session.launch}'
        try:
            with link.open('x') as page:
                page.write('<meta name="referrer" content="no-referrer"><script>location.replace('+json.dumps(url)+')</script>')
            require(webbrowser.open(link.as_uri()), 'Unable to open browser.')
            while not session.expired() or session.lock.locked():
                server.handle_request()
                if session.bearer:
                    link.unlink(missing_ok=True)
        finally:
            link.unlink(missing_ok=True)


def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument('--project',choices=PROJECTS,default='guided-local')
    parser.add_argument('--root',type=Path)
    parser.add_argument('--assets',type=Path,default=ASSETS)
    args=parser.parse_args()
    root=REPO/'.local-certs'/args.project
    if args.project=='sankrav-identity':
        if not args.root or not (args.root/'compose.env').is_file():
            parser.error('Select the installation with --root.')
        root=args.root.resolve()
    elif args.root:
        parser.error('Use the built-in installation path.')
    app=Installation(root,args.project)
    # Independent windows share a single writer lock. Closing one must not release another's work.
    serve(app,args.assets)


if __name__ == '__main__':
    main()
