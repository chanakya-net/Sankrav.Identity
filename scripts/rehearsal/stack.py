"""Disposable copies of Identity and Garage in Docker. They share nothing with other local stacks or with Azure."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from common import REPO, RehearsalError, local_trust, run, wait
import operators
from publisher import Publisher

sys.path.insert(0, str(REPO / 'scripts/ops'))
from local_platform import certificate  # noqa: E402

PROJECT = 'product-rehearsal'
GARAGE = 'garage-rehearsal'
ROOT = REPO / '.local-certs' / PROJECT
ISSUER = 'https://accounts.sankrav.test:8443'
IDENTITY_PORT, ADMIN_PORT, BINDING_PORT, MAIL_PORT, GARAGE_PORT = 28443, 28543, 28643, 28125, 28444
PUBLIC, RECEIVER, CLIENT = 'garage.sankrav.test', 'garage-receiver.sankrav.test', 'garage-web-local'


def commit(source, reference, clean=False):
    if clean and run('git', 'status', '--porcelain', '--untracked-files=no', cwd=source).strip():
        raise RehearsalError(f'{source} has changes that are not committed.')
    return run('git', 'rev-parse', '--verify', reference + '^{commit}', cwd=source).strip()


class Stack:
    def __init__(self, source, reference, say):
        self.say = say
        self.source, self.kit, self.code = Path(source).expanduser().resolve(), ROOT / 'garage', ROOT / 'garage-source'
        self.identity_commit = commit(REPO, 'HEAD', clean=True)
        self.garage_commit = commit(self.source, reference)
        self.owner = self.reviewer = None

    def _garage(self, *args):
        env = dict(os.environ, GARAGE_CONTAINER_PREFIX='garage_rehearsal', GARAGE_IDENTITY_DIR=str(self.kit),
                   REHEARSAL_INFRA=str(REPO / 'infra/rehearsal'), IDENTITY_CLIENTS_NETWORK=PROJECT + '_clients',
                   GARAGE_POSTGRES_PORT='28432', GARAGE_AZURITE_BLOB_PORT='28010', GARAGE_MAILPIT_SMTP_PORT='28026',
                   GARAGE_MAILPIT_UI_PORT='28027')
        backend = self.code / 'src/backend'
        return run('docker', 'compose', '--env-file', '/dev/null', '-p', GARAGE, '-f', backend / 'docker-compose.yml',
                   '-f', backend / 'docker-compose.identity.yml', '-f', REPO / 'infra/rehearsal/garage.yml',
                   '--profile', 'full', *args, cwd=self.code, env=env)

    def start(self):
        remove()
        ROOT.mkdir(mode=0o700, parents=True)
        run('git', 'clone', '--quiet', '--no-checkout', self.source, self.code)
        run('git', 'checkout', '--quiet', '--detach', self.garage_commit, cwd=self.code)
        self.say('Starting a test copy of Identity. The first build takes several minutes.')
        run('bash', 'scripts/dev/start-publishing.sh', 'rehearsal')
        self.say('Starting a test copy of Garage.')
        server = self._issue_server()
        self._garage('up', '--build', '--detach', '--wait', '--wait-timeout', '300')
        self._install_browser()
        self.say('Adding the test server.')
        address = f'https://localhost:{ADMIN_PORT}'
        self.owner = operators.Operator(ROOT, 'login.txt', address)
        self.reviewer = operators.Operator(ROOT, 'reviewer-login.txt', address)
        operators.add_server(self.owner, self.reviewer, server)
        self.server = server

    def _issue_server(self):
        self.kit.mkdir(mode=0o700)
        pin = certificate(self.kit, ROOT, GARAGE, True)
        for host in (PUBLIC, RECEIVER):
            certificate(self.kit, ROOT, host, False)
        shutil.copyfile(ROOT / 'ca.pem', self.kit / 'ca.pem')
        shutil.copyfile(self.kit / (PUBLIC + '.pem'), self.kit / 'tls.crt')
        for file in self.kit.iterdir():
            # The containers run as another user. The folder above stays private.
            file.chmod(0o444)
        return dict(workload=GARAGE, owner='Product Rehearsal', publicOrigin='https://' + PUBLIC, receiverOrigin='https://' + RECEIVER,
                    certificate=pin)

    def _install_browser(self):
        run('bun', 'install', '--cwd', 'src', '--frozen-lockfile', '--ignore-scripts', cwd=self.code)
        run('./src/node_modules/.bin/playwright', 'install', 'chromium', cwd=self.code)

    def register(self, wanted):
        def bootstrap(digest):
            # Only opens this disposable registration, so that the product can be tested at all. It never leaves the test copy.
            context = local_trust(ROOT)
            context.load_cert_chain(ROOT / 'rehearsal.pem', ROOT / 'rehearsal.key')
            local = Publisher(f'https://localhost:{BINDING_PORT}', context)
            item = wait('the test Publisher', lambda: local.waiting(wanted['product'], digest))
            names = ('callback', 'pkce', 'status', 'signals', 'logout', 'events', 'invitations', 'confirmation', 'enrollment',
                     'freshSignIn')
            local.report(item, 'https://rehearsal.sankrav.test', 'test-copy-bootstrap', dict.fromkeys(names, True))

        # The request for the checks can arrive long after the start.
        for operator in (self.owner, self.reviewer):
            operator.sign_in()
        operators.register(self.owner, self.reviewer, self.server, CLIENT, wanted, bootstrap)

    def browse(self):
        """Garage's own browser test: sign up, sign in again, invite someone, let them join and sign out."""
        env = dict(os.environ, GARAGE_IDENTITY_DIR=str(self.kit), IDENTITY_CERT_FILE=str(ROOT / 'tls.pem'),
                   GARAGE_HTTPS_PORT=str(GARAGE_PORT), IDENTITY_HTTPS_PORT=str(IDENTITY_PORT), IDENTITY_MAIL_PORT=str(MAIL_PORT),
                   GARAGE_TEST_EXISTING='1', GARAGE_TEST_INVITE='1')
        result = subprocess.run(['bun', 'src/frontend/tests/local-account.mjs'], cwd=self.code, env=env, capture_output=True, text=True,
                                timeout=300)
        if result.returncode:
            # Garage's test names the failing step and prints no addresses, sessions or mail.
            self.say('  ' + (result.stderr.strip().splitlines() or ['The browser test failed.'])[0].rstrip(' ['))
        return result.returncode == 0

    def query(self, sql):
        container = self._container('postgres')
        result = run('docker', 'exec', '-i', '-e', 'PGOPTIONS=-c default_transaction_read_only=on', container, 'psql', '-XqAt',
                     '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'sankrav_identity', data=sql)
        return json.loads(result)

    def calls(self):
        """Successful calls to the test Identity, as (method, path)."""
        logs = run('docker', 'logs', self._container('https-proxy'))
        entries = [json.loads(line) for line in logs.splitlines() if '"handled request"' in line]
        return [(e['request']['method'], e['request']['uri']) for e in entries if e['status'] == 200]

    def _container(self, name):
        found = run('docker', 'ps', '-q', '--filter', 'label=com.docker.compose.project=' + PROJECT,
                    '--filter', 'label=com.docker.compose.service=identity-' + name).split()
        if len(found) != 1:
            raise RehearsalError(f'Expected one test {name} container.')
        return found[0]


def remove():
    """Remove only what a rehearsal created: these two Docker projects and their private folder."""
    for project in (GARAGE, PROJECT):
        run('docker', 'compose', '-p', project, 'down', '--volumes', '--remove-orphans', cwd=REPO / 'infra')
    if ROOT.exists():
        shutil.rmtree(ROOT)
